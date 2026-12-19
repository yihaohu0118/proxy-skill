//! A small TLS 1.0/1.1 client for the EasyConnect tunnel.
//!
//! The tunnel does not speak TLS the way a web server does:
//! - the server tells tunnel connections apart from HTTPS by the *session id*
//!   in the ClientHello (`L3IP` + zeros for the L3 tunnel, `TCPP` for the TCP
//!   tunnel), so the client has to put an arbitrary session id there;
//! - it negotiates TLS 1.1 with RSA key exchange and an old cipher suite
//!   (`AES128-SHA` or `RC4-SHA`, see `<SSLCipherSuite>` in login_auth.csp).
//!
//! rustls supports neither of these, and OpenSSL 3 needs a legacy build for
//! RC4, so this module implements only what the tunnel needs: RSA key exchange,
//! TLS 1.0/1.1, `TLS_RSA_WITH_AES_{128,256}_CBC_SHA` and
//! `TLS_RSA_WITH_RC4_128_SHA`, and no resumption or renegotiation. The server
//! certificate is verified with webpki unless verification is turned off.

use std::io;
use std::sync::Arc;

use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyInit, KeyIvInit};
use hmac::{Hmac, Mac};
use md5::Md5;
use rand::RngCore;
use rc4::StreamCipher;
use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Encrypt, RsaPublicKey};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use x509_cert::der::{Decode, Encode};

pub const TLS10: u16 = 0x0301;
pub const TLS11: u16 = 0x0302;

pub(crate) const CT_CHANGE_CIPHER_SPEC: u8 = 20;
pub(crate) const CT_ALERT: u8 = 21;
pub(crate) const CT_HANDSHAKE: u8 = 22;
pub(crate) const CT_APPLICATION_DATA: u8 = 23;
const CT_HEARTBEAT: u8 = 24;

const HT_HELLO_REQUEST: u8 = 0;
const HT_CLIENT_HELLO: u8 = 1;
const HT_SERVER_HELLO: u8 = 2;
const HT_CERTIFICATE: u8 = 11;
const HT_SERVER_KEY_EXCHANGE: u8 = 12;
const HT_CERTIFICATE_REQUEST: u8 = 13;
const HT_SERVER_HELLO_DONE: u8 = 14;
const HT_CLIENT_KEY_EXCHANGE: u8 = 16;
const HT_FINISHED: u8 = 20;

const MAX_PLAINTEXT: usize = 16384;
const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 2048;

/// `TLS_EMPTY_RENEGOTIATION_INFO_SCSV`, sent by the official client.
const SCSV_RENEGOTIATION: u16 = 0x00ff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherSuite {
    Rc4Sha,
    Aes128Sha,
    Aes256Sha,
}

impl CipherSuite {
    pub fn id(self) -> u16 {
        match self {
            CipherSuite::Rc4Sha => 0x0005,
            CipherSuite::Aes128Sha => 0x002f,
            CipherSuite::Aes256Sha => 0x0035,
        }
    }

    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            0x0005 => Some(CipherSuite::Rc4Sha),
            0x002f => Some(CipherSuite::Aes128Sha),
            0x0035 => Some(CipherSuite::Aes256Sha),
            _ => None,
        }
    }

    /// Accepts OpenSSL names as used by the server (`AES128-SHA`) and IANA names.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_uppercase().replace('_', "-").as_str() {
            "RC4-SHA" | "RC4-128-SHA" | "TLS-RSA-WITH-RC4-128-SHA" => Some(CipherSuite::Rc4Sha),
            "AES128-SHA" | "AES-128-SHA" | "TLS-RSA-WITH-AES-128-CBC-SHA" => Some(CipherSuite::Aes128Sha),
            "AES256-SHA" | "AES-256-SHA" | "TLS-RSA-WITH-AES-256-CBC-SHA" => Some(CipherSuite::Aes256Sha),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            CipherSuite::Rc4Sha => "RC4-SHA",
            CipherSuite::Aes128Sha => "AES128-SHA",
            CipherSuite::Aes256Sha => "AES256-SHA",
        }
    }

    pub(crate) fn key_len(self) -> usize {
        match self {
            CipherSuite::Rc4Sha | CipherSuite::Aes128Sha => 16,
            CipherSuite::Aes256Sha => 32,
        }
    }

    pub(crate) fn iv_len(self) -> usize {
        match self {
            CipherSuite::Rc4Sha => 0,
            _ => 16,
        }
    }
}

/// How to check the server certificate.
#[derive(Clone)]
pub enum Verify {
    /// Chain to a Mozilla root (webpki-roots) and match this DNS name.
    /// `extra_intermediates` (DER) are used besides what the server sends: the
    /// EasyConnect tunnel sends only its leaf certificate, so the caller passes
    /// the intermediates the same server presented on its verified HTTPS port.
    WebPki { server_name: String, extra_intermediates: Vec<Vec<u8>> },
    /// Accept any certificate. Only for testing or a server with a private CA.
    Insecure,
}

#[derive(Clone)]
pub struct ClientConfig {
    pub version: u16,
    pub session_id: [u8; 32],
    pub suites: Vec<CipherSuite>,
    /// Add the heartbeat extension (type 15) the official client sends.
    pub heartbeat_ext: bool,
    pub verify: Verify,
}

impl ClientConfig {
    /// Session id is `tag` (e.g. `b"L3IP"`) padded with zeros to 32 bytes.
    pub fn tunnel(tag: &[u8], suites: Vec<CipherSuite>, verify: Verify) -> Self {
        let mut session_id = [0u8; 32];
        let n = tag.len().min(32);
        session_id[..n].copy_from_slice(&tag[..n]);
        ClientConfig { version: TLS11, session_id, suites, heartbeat_ext: true, verify }
    }
}

#[derive(Debug, Clone)]
pub struct HandshakeInfo {
    pub version: u16,
    pub suite: CipherSuite,
    pub server_session_id: Vec<u8>,
    /// DER certificates as sent by the server, leaf first.
    pub peer_certs: Vec<Vec<u8>>,
}

fn proto_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

// ---------------------------------------------------------------------------
// PRF (RFC 2246 / RFC 4346 section 5): P_MD5(S1) xor P_SHA1(S2)

fn p_hash<M: Mac + KeyInit + Clone>(secret: &[u8], seed: &[u8], out: &mut [u8]) {
    let base = <M as KeyInit>::new_from_slice(secret).expect("HMAC accepts any key length");
    // A(1) = HMAC(secret, seed)
    let mut a = {
        let mut m = base.clone();
        m.update(seed);
        m.finalize().into_bytes()
    };
    let mut pos = 0;
    while pos < out.len() {
        let mut m = base.clone();
        m.update(&a);
        m.update(seed);
        let block = m.finalize().into_bytes();
        let n = (out.len() - pos).min(block.len());
        out[pos..pos + n].copy_from_slice(&block[..n]);
        pos += n;
        let mut m = base.clone();
        m.update(&a);
        a = m.finalize().into_bytes();
    }
}

/// TLS 1.0/1.1 pseudo-random function.
pub fn prf10(secret: &[u8], label: &[u8], seed: &[u8], out: &mut [u8]) {
    let half = secret.len().div_ceil(2);
    let s1 = &secret[..half];
    let s2 = &secret[secret.len() - half..];
    let mut label_seed = Vec::with_capacity(label.len() + seed.len());
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);
    let mut md5_out = vec![0u8; out.len()];
    p_hash::<Hmac<Md5>>(s1, &label_seed, &mut md5_out);
    p_hash::<Hmac<Sha1>>(s2, &label_seed, out);
    for (o, m) in out.iter_mut().zip(md5_out.iter()) {
        *o ^= m;
    }
}

// ---------------------------------------------------------------------------
// Record protection

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

enum Bulk {
    Null,
    Rc4(Box<rc4::Rc4<rc4::consts::U16>>),
    Cbc { key: Vec<u8>, implicit_iv: Option<[u8; 16]> },
}

/// One direction of record protection.
pub struct CipherState {
    bulk: Bulk,
    mac_key: Vec<u8>,
    seq: u64,
    version: u16,
}

impl CipherState {
    pub(crate) fn null() -> Self {
        CipherState { bulk: Bulk::Null, mac_key: Vec::new(), seq: 0, version: TLS10 }
    }

    pub(crate) fn new(suite: CipherSuite, version: u16, mac_key: &[u8], key: &[u8], iv: &[u8]) -> Self {
        let bulk = match suite {
            CipherSuite::Rc4Sha => {
                let c = <rc4::Rc4<rc4::consts::U16> as rc4::KeyInit>::new_from_slice(key).expect("16-byte RC4 key");
                Bulk::Rc4(Box::new(c))
            }
            CipherSuite::Aes128Sha | CipherSuite::Aes256Sha => {
                // TLS 1.0 chains the IV across records; TLS 1.1 sends one per record.
                let implicit_iv = if version == TLS10 {
                    let mut v = [0u8; 16];
                    v.copy_from_slice(&iv[..16]);
                    Some(v)
                } else {
                    None
                };
                Bulk::Cbc { key: key.to_vec(), implicit_iv }
            }
        };
        CipherState { bulk, mac_key: mac_key.to_vec(), seq: 0, version }
    }

    fn mac(&self, content_type: u8, data: &[u8]) -> [u8; 20] {
        let mut m = <Hmac<Sha1> as KeyInit>::new_from_slice(&self.mac_key).expect("HMAC key");
        m.update(&self.seq.to_be_bytes());
        m.update(&[content_type]);
        m.update(&self.version.to_be_bytes());
        m.update(&(data.len() as u16).to_be_bytes());
        m.update(data);
        m.finalize().into_bytes().into()
    }

    /// Appends a full record (header + protected payload) to `out`.
    pub fn seal_into(&mut self, content_type: u8, record_version: u16, plain: &[u8], out: &mut Vec<u8>) {
        let header_at = out.len();
        out.extend_from_slice(&[content_type, (record_version >> 8) as u8, record_version as u8, 0, 0]);
        let body_at = out.len();
        match &mut self.bulk {
            Bulk::Null => out.extend_from_slice(plain),
            Bulk::Rc4(_) => {
                let mac = self.mac(content_type, plain);
                out.extend_from_slice(plain);
                out.extend_from_slice(&mac);
                if let Bulk::Rc4(c) = &mut self.bulk {
                    c.apply_keystream(&mut out[body_at..]);
                }
            }
            Bulk::Cbc { .. } => {
                let mac = self.mac(content_type, plain);
                let Bulk::Cbc { key, implicit_iv } = &mut self.bulk else { unreachable!() };
                let iv: [u8; 16] = match implicit_iv {
                    Some(v) => *v,
                    None => {
                        let mut v = [0u8; 16];
                        rand::thread_rng().fill_bytes(&mut v);
                        out.extend_from_slice(&v);
                        v
                    }
                };
                let enc_at = out.len();
                out.extend_from_slice(plain);
                out.extend_from_slice(&mac);
                let unpadded = plain.len() + mac.len();
                let pad = 15 - (unpadded % 16); // pad bytes besides the length byte
                out.extend(std::iter::repeat_n(pad as u8, pad + 1));
                let buf = &mut out[enc_at..];
                let len = buf.len();
                let res = if key.len() == 16 {
                    Aes128CbcEnc::new_from_slices(key, &iv)
                        .unwrap()
                        .encrypt_padded_mut::<NoPadding>(buf, len)
                        .map(|_| ())
                } else {
                    Aes256CbcEnc::new_from_slices(key, &iv)
                        .unwrap()
                        .encrypt_padded_mut::<NoPadding>(buf, len)
                        .map(|_| ())
                };
                res.expect("length is a multiple of the block size");
                if let Some(v) = implicit_iv {
                    v.copy_from_slice(&out[out.len() - 16..]);
                }
            }
        }
        self.seq = self.seq.wrapping_add(1);
        let body_len = (out.len() - body_at) as u16;
        out[header_at + 3..header_at + 5].copy_from_slice(&body_len.to_be_bytes());
    }

    /// Decrypts and authenticates a record body in place; returns the plaintext range.
    pub fn open(&mut self, content_type: u8, body: &mut [u8]) -> io::Result<std::ops::Range<usize>> {
        let range = match &mut self.bulk {
            Bulk::Null => 0..body.len(),
            Bulk::Rc4(c) => {
                if body.len() < 20 {
                    return Err(proto_err("record shorter than its MAC"));
                }
                c.apply_keystream(body);
                let plain_len = body.len() - 20;
                let mac = self.mac(content_type, &body[..plain_len]);
                if !ct_eq(&mac, &body[plain_len..]) {
                    return Err(proto_err("bad record MAC"));
                }
                0..plain_len
            }
            Bulk::Cbc { key, implicit_iv } => {
                let (iv, start) = match implicit_iv {
                    Some(v) => (*v, 0),
                    None => {
                        if body.len() < 16 {
                            return Err(proto_err("record shorter than its IV"));
                        }
                        let mut v = [0u8; 16];
                        v.copy_from_slice(&body[..16]);
                        (v, 16)
                    }
                };
                let enc = &mut body[start..];
                if !enc.len().is_multiple_of(16) || enc.len() < 32 {
                    return Err(proto_err("bad CBC record length"));
                }
                let next_iv: [u8; 16] = enc[enc.len() - 16..].try_into().unwrap();
                let res = if key.len() == 16 {
                    Aes128CbcDec::new_from_slices(key, &iv).unwrap().decrypt_padded_mut::<NoPadding>(enc).map(|_| ())
                } else {
                    Aes256CbcDec::new_from_slices(key, &iv).unwrap().decrypt_padded_mut::<NoPadding>(enc).map(|_| ())
                };
                res.map_err(|_| proto_err("CBC decrypt"))?;
                if let Some(v) = implicit_iv {
                    *v = next_iv;
                }
                let pad = enc[enc.len() - 1] as usize;
                let mut pad_ok = pad + 1 + 20 <= enc.len();
                if pad_ok {
                    pad_ok = enc[enc.len() - 1 - pad..].iter().all(|&b| b as usize == pad);
                }
                // On bad padding still compute a MAC so failures look alike.
                let strip = if pad_ok { pad + 1 } else { 0 };
                let plain_len = enc.len().saturating_sub(strip + 20);
                let mac = self.mac(content_type, &enc[..plain_len]);
                let mac_ok = ct_eq(&mac, &enc[plain_len..plain_len + 20]);
                if !(pad_ok && mac_ok) {
                    return Err(proto_err("bad record MAC"));
                }
                start..start + plain_len
            }
        };
        self.seq = self.seq.wrapping_add(1);
        Ok(range)
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---------------------------------------------------------------------------
// Handshake messages

/// ClientHello handshake message (with its 4-byte header).
pub fn build_client_hello(cfg: &ClientConfig, random: &[u8; 32]) -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    body.extend_from_slice(&cfg.version.to_be_bytes());
    body.extend_from_slice(random);
    body.push(cfg.session_id.len() as u8);
    body.extend_from_slice(&cfg.session_id);
    let mut suites: Vec<u16> = cfg.suites.iter().map(|s| s.id()).collect();
    suites.push(SCSV_RENEGOTIATION);
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // compression: null only
    if cfg.heartbeat_ext {
        // extensions: heartbeat(15), length 1, mode peer_allowed_to_send(1)
        body.extend_from_slice(&[0x00, 0x05, 0x00, 0x0f, 0x00, 0x01, 0x01]);
    }
    handshake_msg(HT_CLIENT_HELLO, &body)
}

pub(crate) fn handshake_msg(t: u8, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(4 + body.len());
    m.push(t);
    m.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    m.extend_from_slice(body);
    m
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub version: u16,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub suite: u16,
    pub compression: u8,
}

/// Parses a ServerHello body (without the handshake header).
pub fn parse_server_hello(b: &[u8]) -> io::Result<ServerHello> {
    let mut r = Reader::new(b);
    let version = r.u16()?;
    let random: [u8; 32] = r.take(32)?.try_into().unwrap();
    let sid_len = r.u8()? as usize;
    if sid_len > 32 {
        return Err(proto_err("session id too long"));
    }
    let session_id = r.take(sid_len)?.to_vec();
    let suite = r.u16()?;
    let compression = r.u8()?;
    // Extensions, if any, are ignored.
    Ok(ServerHello { version, random, session_id, suite, compression })
}

/// Parses a Certificate body into DER certificates, leaf first.
pub fn parse_certificate_list(b: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    let mut r = Reader::new(b);
    let total = r.u24()? as usize;
    let mut list = Reader::new(r.take(total)?);
    let mut certs = Vec::new();
    while !list.is_empty() {
        let n = list.u24()? as usize;
        certs.push(list.take(n)?.to_vec());
    }
    Ok(certs)
}

/// Finds the session id in the first ServerHello of a raw TLS byte stream (as
/// read from the socket). Used to recover the server-chosen session id from a
/// rustls connection, which does not expose it.
pub fn session_id_from_server_stream(raw: &[u8]) -> Option<Vec<u8>> {
    let mut hs = Vec::new();
    let mut rest = raw;
    while rest.len() >= 5 {
        let len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if rest.len() < 5 + len {
            break;
        }
        if rest[0] == CT_HANDSHAKE {
            hs.extend_from_slice(&rest[5..5 + len]);
        } else if !hs.is_empty() {
            break;
        }
        rest = &rest[5 + len..];
        if hs.len() >= 4 {
            let mlen = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
            if hs.len() >= 4 + mlen {
                break;
            }
        }
    }
    if hs.len() < 4 || hs[0] != HT_SERVER_HELLO {
        return None;
    }
    let mlen = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
    let body = hs.get(4..4 + mlen)?;
    parse_server_hello(body).ok().map(|sh| sh.session_id)
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Reader { b }
    }
    fn is_empty(&self) -> bool {
        self.b.is_empty()
    }
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.b.len() < n {
            return Err(proto_err("truncated handshake message"));
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> io::Result<u16> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }
    fn u24(&mut self) -> io::Result<u32> {
        let s = self.take(3)?;
        Ok(u32::from_be_bytes([0, s[0], s[1], s[2]]))
    }
}

/// RSA public key from a DER X.509 certificate.
pub fn rsa_key_from_cert(der: &[u8]) -> io::Result<RsaPublicKey> {
    let cert = x509_cert::Certificate::from_der(der).map_err(|e| proto_err(format!("certificate: {e}")))?;
    let spki = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| proto_err(format!("certificate key: {e}")))?;
    RsaPublicKey::from_public_key_der(&spki).map_err(|_| proto_err("server key is not RSA"))
}

fn verify_chain(certs: &[Vec<u8>], verify: &Verify) -> io::Result<()> {
    let (server_name, extra) = match verify {
        Verify::Insecure => return Ok(()),
        Verify::WebPki { server_name, extra_intermediates } => (server_name, extra_intermediates),
    };
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    let leaf_der = certs.first().ok_or_else(|| proto_err("server sent no certificate"))?;
    let leaf = CertificateDer::from(leaf_der.as_slice());
    let ee = webpki::EndEntityCert::try_from(&leaf).map_err(|e| proto_err(format!("certificate: {e}")))?;
    let intermediates: Vec<CertificateDer<'_>> =
        certs[1..].iter().chain(extra.iter()).map(|c| CertificateDer::from(c.as_slice())).collect();
    ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        webpki_roots::TLS_SERVER_ROOTS,
        &intermediates,
        UnixTime::now(),
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|e| proto_err(format!("tunnel certificate not trusted: {e}")))?;
    let name = ServerName::try_from(server_name.as_str()).map_err(|_| proto_err("bad server name"))?;
    ee.verify_is_valid_for_subject_name(&name)
        .map_err(|e| proto_err(format!("tunnel certificate does not match {server_name}: {e}")))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Connection

/// Reading side of a record stream.
pub struct RecordReader<R> {
    io: R,
    state: CipherState,
    buf: Vec<u8>,
}

/// Writing side of a record stream.
pub struct RecordWriter<W> {
    io: W,
    state: CipherState,
    version: u16,
    out: Vec<u8>,
}

impl<R: AsyncRead + Unpin> RecordReader<R> {
    fn new(io: R) -> Self {
        RecordReader { io, state: CipherState::null(), buf: Vec::with_capacity(MAX_CIPHERTEXT) }
    }

    /// Reads one record. Returns `(content_type, plaintext)`, or `None` at EOF.
    async fn read_raw(&mut self) -> io::Result<Option<(u8, &[u8])>> {
        let mut hdr = [0u8; 5];
        match self.io.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        if hdr[1] != 3 {
            return Err(proto_err(format!("not a TLS record (type {}, version {:02x}{:02x})", hdr[0], hdr[1], hdr[2])));
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len > MAX_CIPHERTEXT {
            return Err(proto_err("record too long"));
        }
        self.buf.resize(len, 0);
        self.io.read_exact(&mut self.buf).await?;
        let range = self.state.open(hdr[0], &mut self.buf)?;
        Ok(Some((hdr[0], &self.buf[range])))
    }

    /// Next application-data payload. `None` on EOF or close_notify.
    pub async fn read_record(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            let Some((ct, data)) = self.read_raw().await? else { return Ok(None) };
            match ct {
                CT_APPLICATION_DATA => {
                    if data.is_empty() {
                        continue;
                    }
                    return Ok(Some(data.to_vec()));
                }
                CT_ALERT => {
                    if data.len() >= 2 && data[1] == 0 {
                        return Ok(None); // close_notify
                    }
                    if data.len() >= 2 && data[0] == 1 {
                        continue; // warning
                    }
                    return Err(proto_err(format!("TLS alert {}", data.get(1).copied().unwrap_or(0))));
                }
                CT_HANDSHAKE => {
                    // HelloRequest (renegotiation) is ignored, as is anything else.
                    continue;
                }
                CT_HEARTBEAT => {
                    // The ClientHello advertises the heartbeat extension like the
                    // official client; requests are not answered, just skipped.
                    log::debug!("ignored a TLS heartbeat record ({} bytes)", data.len());
                    continue;
                }
                other => return Err(proto_err(format!("unexpected record type {other}"))),
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> RecordWriter<W> {
    fn new(io: W) -> Self {
        RecordWriter { io, state: CipherState::null(), version: TLS10, out: Vec::with_capacity(MAX_CIPHERTEXT) }
    }

    fn queue(&mut self, ct: u8, data: &[u8]) {
        for chunk in data.chunks(MAX_PLAINTEXT) {
            self.state.seal_into(ct, self.version, chunk, &mut self.out);
        }
    }

    async fn flush_out(&mut self) -> io::Result<()> {
        if !self.out.is_empty() {
            self.io.write_all(&self.out).await?;
            self.out.clear();
        }
        self.io.flush().await
    }

    /// Writes `data` as application data (one record per 16 KiB).
    pub async fn write_record(&mut self, data: &[u8]) -> io::Result<()> {
        self.queue(CT_APPLICATION_DATA, data);
        self.flush_out().await
    }

    /// Writes each item as its own record, with a single flush.
    pub async fn write_records<'a>(&mut self, items: impl IntoIterator<Item = &'a [u8]>) -> io::Result<()> {
        for item in items {
            self.queue(CT_APPLICATION_DATA, item);
        }
        self.flush_out().await
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.queue(CT_ALERT, &[1, 0]);
        let _ = self.flush_out().await;
        self.io.shutdown().await
    }
}

pub struct TlsStream<S> {
    pub reader: RecordReader<BufReader<ReadHalf<S>>>,
    pub writer: RecordWriter<WriteHalf<S>>,
    pub info: HandshakeInfo,
}

impl<S: AsyncRead + AsyncWrite> TlsStream<S> {
    pub fn into_split(self) -> (RecordReader<BufReader<ReadHalf<S>>>, RecordWriter<WriteHalf<S>>) {
        (self.reader, self.writer)
    }
}

/// Collects handshake messages that may be split over or packed into records.
struct HandshakeBuf {
    pending: Vec<u8>,
}

impl HandshakeBuf {
    fn next_msg(&mut self) -> Option<(u8, Vec<u8>)> {
        if self.pending.len() < 4 {
            return None;
        }
        let len = u32::from_be_bytes([0, self.pending[1], self.pending[2], self.pending[3]]) as usize;
        if self.pending.len() < 4 + len {
            return None;
        }
        let msg: Vec<u8> = self.pending.drain(..4 + len).collect();
        Some((msg[0], msg))
    }
}

/// Runs the handshake over `io` and returns a stream ready for application data.
pub async fn connect<S>(io: S, cfg: &ClientConfig) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if cfg.suites.is_empty() {
        return Err(proto_err("no cipher suites configured"));
    }
    let (r, w) = tokio::io::split(io);
    let mut reader = RecordReader::new(BufReader::with_capacity(64 << 10, r));
    let mut writer = RecordWriter::new(w);
    let mut transcript: Vec<u8> = Vec::with_capacity(4096);

    let mut client_random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut client_random);
    let hello = build_client_hello(cfg, &client_random);
    transcript.extend_from_slice(&hello);
    writer.version = TLS10; // record version of the first flight, as most clients do
    writer.queue(CT_HANDSHAKE, &hello);
    writer.flush_out().await?;

    let mut hs = HandshakeBuf { pending: Vec::new() };
    let mut server_hello: Option<ServerHello> = None;
    let mut certs: Vec<Vec<u8>> = Vec::new();
    let mut cert_requested = false;

    'flight: loop {
        let (ct, data) = reader.read_raw().await?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "server closed the connection during the TLS handshake")
        })?;
        match ct {
            CT_HANDSHAKE => hs.pending.extend_from_slice(data),
            CT_ALERT => {
                return Err(proto_err(format!(
                    "server sent TLS alert {} during handshake (cipher suite or version not accepted?)",
                    data.get(1).copied().unwrap_or(0)
                )))
            }
            other => return Err(proto_err(format!("unexpected record type {other} during handshake"))),
        }
        while let Some((t, msg)) = hs.next_msg() {
            if t != HT_HELLO_REQUEST {
                // HelloRequest is not part of the handshake hash.
                transcript.extend_from_slice(&msg);
            }
            let body = &msg[4..];
            match t {
                HT_SERVER_HELLO => server_hello = Some(parse_server_hello(body)?),
                HT_CERTIFICATE => certs = parse_certificate_list(body)?,
                HT_CERTIFICATE_REQUEST => cert_requested = true,
                HT_SERVER_KEY_EXCHANGE => {
                    return Err(proto_err("server chose a key exchange other than RSA"));
                }
                HT_SERVER_HELLO_DONE => break 'flight,
                HT_HELLO_REQUEST => {}
                other => return Err(proto_err(format!("unexpected handshake message {other}"))),
            }
        }
    }

    let sh = server_hello.ok_or_else(|| proto_err("no ServerHello"))?;
    if sh.version < TLS10 || sh.version > cfg.version {
        return Err(proto_err(format!("server chose TLS version {:04x}", sh.version)));
    }
    let suite = CipherSuite::from_id(sh.suite)
        .filter(|s| cfg.suites.contains(s))
        .ok_or_else(|| proto_err(format!("server chose cipher suite {:04x} that was not offered", sh.suite)))?;
    if sh.compression != 0 {
        return Err(proto_err("server chose compression"));
    }
    verify_chain(&certs, &cfg.verify)?;
    let server_key = rsa_key_from_cert(certs.first().ok_or_else(|| proto_err("server sent no certificate"))?)?;

    // Pre-master secret: offered version + 46 random bytes, RSA-encrypted.
    let mut pms = [0u8; 48];
    pms[..2].copy_from_slice(&cfg.version.to_be_bytes());
    rand::thread_rng().fill_bytes(&mut pms[2..]);
    let enc_pms = server_key
        .encrypt(&mut rand::thread_rng(), Pkcs1v15Encrypt, &pms)
        .map_err(|e| proto_err(format!("RSA: {e}")))?;

    writer.version = sh.version;
    if cert_requested {
        // No client certificate: an empty Certificate message.
        let m = handshake_msg(HT_CERTIFICATE, &[0, 0, 0]);
        transcript.extend_from_slice(&m);
        writer.queue(CT_HANDSHAKE, &m);
    }
    let mut cke_body = Vec::with_capacity(2 + enc_pms.len());
    cke_body.extend_from_slice(&(enc_pms.len() as u16).to_be_bytes());
    cke_body.extend_from_slice(&enc_pms);
    let cke = handshake_msg(HT_CLIENT_KEY_EXCHANGE, &cke_body);
    transcript.extend_from_slice(&cke);
    writer.queue(CT_HANDSHAKE, &cke);

    // Keys.
    let mut seed = Vec::with_capacity(64);
    seed.extend_from_slice(&client_random);
    seed.extend_from_slice(&sh.random);
    let mut master = [0u8; 48];
    prf10(&pms, b"master secret", &seed, &mut master);
    let mut ks_seed = Vec::with_capacity(64);
    ks_seed.extend_from_slice(&sh.random);
    ks_seed.extend_from_slice(&client_random);
    let (mac_len, key_len, iv_len) = (20, suite.key_len(), suite.iv_len());
    let mut kb = vec![0u8; 2 * (mac_len + key_len + iv_len)];
    prf10(&master, b"key expansion", &ks_seed, &mut kb);
    let (c_mac, rest) = kb.split_at(mac_len);
    let (s_mac, rest) = rest.split_at(mac_len);
    let (c_key, rest) = rest.split_at(key_len);
    let (s_key, rest) = rest.split_at(key_len);
    let (c_iv, s_iv) = rest.split_at(iv_len);

    writer.queue(CT_CHANGE_CIPHER_SPEC, &[1]);
    writer.state = CipherState::new(suite, sh.version, c_mac, c_key, c_iv);
    let client_finished = handshake_msg(HT_FINISHED, &finished_data(&master, b"client finished", &transcript));
    transcript.extend_from_slice(&client_finished);
    writer.queue(CT_HANDSHAKE, &client_finished);
    writer.flush_out().await?;

    // Server ChangeCipherSpec + Finished.
    let mut got_ccs = false;
    loop {
        let (ct, data) = reader.read_raw().await?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "server closed the connection after key exchange")
        })?;
        match ct {
            CT_CHANGE_CIPHER_SPEC if !got_ccs => {
                got_ccs = true;
                reader.state = CipherState::new(suite, sh.version, s_mac, s_key, s_iv);
            }
            CT_HANDSHAKE if got_ccs => {
                hs.pending.extend_from_slice(data);
                if let Some((t, msg)) = hs.next_msg() {
                    if t != HT_FINISHED {
                        return Err(proto_err(format!("expected Finished, got handshake message {t}")));
                    }
                    let expected = finished_data(&master, b"server finished", &transcript);
                    if !ct_eq(&msg[4..], &expected) {
                        return Err(proto_err("server Finished does not verify"));
                    }
                    break;
                }
            }
            CT_HANDSHAKE => {
                // e.g. NewSessionTicket before ChangeCipherSpec: ignore.
                continue;
            }
            CT_ALERT => {
                return Err(proto_err(format!(
                    "server sent TLS alert {} after key exchange",
                    data.get(1).copied().unwrap_or(0)
                )))
            }
            other => return Err(proto_err(format!("unexpected record type {other}"))),
        }
    }

    Ok(TlsStream {
        reader,
        writer,
        info: HandshakeInfo { version: sh.version, suite, server_session_id: sh.session_id, peer_certs: certs },
    })
}

pub(crate) fn finished_data(master: &[u8], label: &[u8], transcript: &[u8]) -> [u8; 12] {
    let mut seed = Vec::with_capacity(36);
    seed.extend_from_slice(&Md5::digest(transcript));
    seed.extend_from_slice(&Sha1::digest(transcript));
    let mut out = [0u8; 12];
    prf10(master, label, &seed, &mut out);
    out
}

/// Shared handle so tests and callers can hold configs cheaply.
pub type SharedConfig = Arc<ClientConfig>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prf_matches_reference_vector() {
        // TLS 1.0/1.1 PRF test vector (secret 48x0xab, seed 64x0xcd, label
        // "PRF Testvector", 104 bytes); see the tls-prf vectors published on the
        // IETF TLS mailing list and used by several TLS test suites.
        let secret = [0xabu8; 48];
        let seed = [0xcdu8; 64];
        let mut out = [0u8; 104];
        prf10(&secret, b"PRF Testvector", &seed, &mut out);
        let expected = hex::decode(
            "d3d4d1e349b5d515044666d51de32bab258cb521b6b053463e354832fd976754\
             443bcf9a296519bc289abcbc1187e4ebd31e602353776c408aafb74cbc85eff6\
             9255f9788faa184cbb957a9819d84a5d7eb006eb459d3ae8de9810454b8b2d8f\
             1afbc655a8c9a013",
        )
        .unwrap();
        assert_eq!(out.to_vec(), expected);
    }

    #[test]
    fn client_hello_layout() {
        let cfg = ClientConfig::tunnel(b"L3IP", vec![CipherSuite::Aes128Sha, CipherSuite::Rc4Sha], Verify::Insecure);
        let random = [7u8; 32];
        let m = build_client_hello(&cfg, &random);
        assert_eq!(m[0], HT_CLIENT_HELLO);
        let len = u32::from_be_bytes([0, m[1], m[2], m[3]]) as usize;
        assert_eq!(len, m.len() - 4);
        let b = &m[4..];
        assert_eq!(&b[0..2], &[0x03, 0x02]); // TLS 1.1
        assert_eq!(&b[2..34], &random);
        assert_eq!(b[34], 32); // session id length
        assert_eq!(&b[35..39], b"L3IP");
        assert!(b[39..67].iter().all(|&x| x == 0));
        assert_eq!(&b[67..69], &[0, 6]); // 3 suites
        assert_eq!(&b[69..75], &[0x00, 0x2f, 0x00, 0x05, 0x00, 0xff]);
        assert_eq!(&b[75..77], &[1, 0]); // null compression
        assert_eq!(&b[77..], &[0x00, 0x05, 0x00, 0x0f, 0x00, 0x01, 0x01]); // heartbeat ext
    }

    #[test]
    fn server_hello_and_session_id_from_stream() {
        let mut body = vec![0x03, 0x02];
        body.extend_from_slice(&[9u8; 32]);
        body.push(32);
        body.extend_from_slice(&[0xAA; 32]);
        body.extend_from_slice(&[0x00, 0x2f, 0x00]);
        let sh = parse_server_hello(&body).unwrap();
        assert_eq!(sh.version, TLS11);
        assert_eq!(sh.suite, 0x002f);
        assert_eq!(sh.session_id, vec![0xAA; 32]);

        // Wrap as it would appear on the wire, split over two records.
        let msg = handshake_msg(HT_SERVER_HELLO, &body);
        let (a, b) = msg.split_at(10);
        let mut wire = Vec::new();
        for part in [a, b] {
            wire.extend_from_slice(&[CT_HANDSHAKE, 3, 3]);
            wire.extend_from_slice(&(part.len() as u16).to_be_bytes());
            wire.extend_from_slice(part);
        }
        assert_eq!(session_id_from_server_stream(&wire), Some(vec![0xAA; 32]));
        assert_eq!(session_id_from_server_stream(&wire[..8]), None);
    }

    #[test]
    fn suite_names() {
        assert_eq!(CipherSuite::from_name("AES128-SHA"), Some(CipherSuite::Aes128Sha));
        assert_eq!(CipherSuite::from_name("rc4-sha"), Some(CipherSuite::Rc4Sha));
        assert_eq!(CipherSuite::from_name("TLS_RSA_WITH_AES_256_CBC_SHA"), Some(CipherSuite::Aes256Sha));
        assert_eq!(CipherSuite::from_name("ECDHE-RSA-AES128-GCM-SHA256"), None);
    }

    fn roundtrip(suite: CipherSuite, version: u16) {
        let mac = [1u8; 20];
        let key = vec![2u8; suite.key_len()];
        let iv = vec![3u8; suite.iv_len()];
        let mut tx = CipherState::new(suite, version, &mac, &key, &iv);
        let mut rx = CipherState::new(suite, version, &mac, &key, &iv);
        for len in [0usize, 1, 15, 16, 17, 1400, 16384] {
            let plain: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut wire = Vec::new();
            tx.seal_into(CT_APPLICATION_DATA, version, &plain, &mut wire);
            assert_eq!(wire[0], CT_APPLICATION_DATA);
            let body_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
            assert_eq!(body_len, wire.len() - 5);
            let mut body = wire[5..].to_vec();
            let r = rx.open(CT_APPLICATION_DATA, &mut body).unwrap();
            assert_eq!(&body[r], &plain[..]);
        }
        // Tampering is detected.
        let mut wire = Vec::new();
        tx.seal_into(CT_APPLICATION_DATA, version, b"hello world", &mut wire);
        let mut body = wire[5..].to_vec();
        let last = body.len() - 1;
        body[last / 2] ^= 1;
        assert!(rx.open(CT_APPLICATION_DATA, &mut body).is_err());
    }

    #[test]
    fn record_roundtrip_all_suites() {
        roundtrip(CipherSuite::Aes128Sha, TLS11);
        roundtrip(CipherSuite::Aes256Sha, TLS11);
        roundtrip(CipherSuite::Aes128Sha, TLS10);
        roundtrip(CipherSuite::Rc4Sha, TLS11);
    }
}
