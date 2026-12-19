//! The EasyConnect web login: `login_auth.csp` → `login_psw.csp` → optional
//! SMS / TOTP step, ending with an authorized TWFID session cookie.

use std::io;

use rsa::{BigUint, Pkcs1v15Encrypt, RsaPublicKey};

use crate::https::{HttpsClient, Request, UA_LINUX, UA_WINDOWS};
use crate::secret::Secret;
use crate::xmltag::tag;

/// What `/por/login_auth.csp?apiversion=1` tells us before login.
#[derive(Debug, Clone)]
pub struct AuthInfo {
    pub twfid: Secret,
    pub rsa_modulus_hex: String,
    pub rsa_exponent: u32,
    pub csrf_code: Option<Secret>,
    pub captcha_required: bool,
    pub server_version: Option<String>,
    /// `<SSLCipherSuite><EC>..</EC>`: the cipher the tunnel expects.
    pub tunnel_cipher_hint: Option<String>,
}

pub fn parse_login_auth(xml: &str) -> io::Result<AuthInfo> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    let twfid = tag(xml, "TwfID").filter(|s| !s.is_empty()).ok_or_else(|| bad("login_auth: no TwfID"))?;
    let key = tag(xml, "RSA_ENCRYPT_KEY").filter(|s| !s.is_empty()).ok_or_else(|| bad("login_auth: no RSA key"))?;
    let exp = match tag(xml, "RSA_ENCRYPT_EXP") {
        Some(e) if !e.is_empty() => e.parse().map_err(|_| bad("login_auth: bad RSA exponent"))?,
        _ => 65537,
    };
    let section = tag(xml, "SSLCipherSuite").unwrap_or("");
    Ok(AuthInfo {
        twfid: Secret::new(twfid),
        rsa_modulus_hex: key.to_string(),
        rsa_exponent: exp,
        csrf_code: tag(xml, "CSRF_RAND_CODE").filter(|s| !s.is_empty()).map(Secret::new),
        captcha_required: tag(xml, "RndImg") == Some("1"),
        server_version: tag(xml, "VPNVERSION").map(str::to_string),
        tunnel_cipher_hint: tag(section, "EC").filter(|s| !s.is_empty()).map(str::to_string),
    })
}

/// RSA-PKCS#1 v1.5 encrypts `password` (with `_<csrf>` appended when the server
/// sent a CSRF code) and returns lowercase hex, as `login_psw.csp` expects.
pub fn encrypt_password(
    password: &Secret,
    csrf: Option<&Secret>,
    modulus_hex: &str,
    exponent: u32,
) -> io::Result<String> {
    let n = BigUint::parse_bytes(modulus_hex.trim().as_bytes(), 16)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad RSA modulus"))?;
    let key = RsaPublicKey::new(n, BigUint::from(exponent))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad RSA key: {e}")))?;
    let mut plain = password.expose().as_bytes().to_vec();
    if let Some(c) = csrf {
        plain.push(b'_');
        plain.extend_from_slice(c.expose().as_bytes());
    }
    let res = key.encrypt(&mut rand::thread_rng(), Pkcs1v15Encrypt, &plain);
    zeroize::Zeroize::zeroize(&mut plain);
    let ct = res.map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("RSA encrypt: {e}")))?;
    Ok(hex::encode(ct))
}

/// What the server wants after a login step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// Logged in. Carries the new TWFID if the server rotated it.
    Done(Option<String>),
    Sms,
    Totp,
    Certificate,
    /// Login refused; the server's message (no secrets).
    Failed(String),
    /// Another factor this client does not implement.
    Unsupported(String),
}

pub fn parse_login_result(xml: &str) -> Next {
    let next_auth = tag(xml, "NextAuth");
    let next_service = tag(xml, "NextService").unwrap_or("");
    if next_service == "auth/sms" || next_auth == Some("2") {
        return Next::Sms;
    }
    if next_service == "auth/token" || next_auth == Some("7") || tag(xml, "NextServiceSubType") == Some("totp") {
        return Next::Totp;
    }
    if next_auth == Some("0") || next_service == "auth/cert" {
        return Next::Certificate;
    }
    if let Some(n) = next_auth {
        if n != "-1" && !n.is_empty() {
            return Next::Unsupported(format!("NextAuth={n} NextService={next_service}"));
        }
    }
    if tag(xml, "Result") == Some("1") {
        return Next::Done(tag(xml, "TwfID").filter(|s| !s.is_empty()).map(str::to_string));
    }
    Next::Failed(server_message(xml))
}

/// A short, secret-free description of a failure reply.
pub fn server_message(xml: &str) -> String {
    let msg = tag(xml, "Message").or_else(|| tag(xml, "ErrMsg")).unwrap_or("").trim();
    let code = tag(xml, "ErrorCode").unwrap_or("");
    let mut s = String::new();
    if !msg.is_empty() {
        s.push_str(msg);
    }
    if !code.is_empty() {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(&format!("(ErrorCode {code})"));
    }
    if s.is_empty() {
        s.push_str("no message from server");
    }
    s.chars().take(300).collect()
}

/// Source of interactive answers during login.
pub trait Prompter: Send + Sync {
    /// Asks for a one-time code (`kind` is "SMS" or "TOTP"). `hint` is shown to the user.
    fn code(&self, kind: &str, hint: &str) -> io::Result<String>;
    /// Asks for the captcha shown in the image saved at `path`.
    fn captcha(&self, path: &std::path::Path) -> io::Result<String>;
}

/// Refuses every question: for unattended re-login.
pub struct NoPrompt;

impl Prompter for NoPrompt {
    fn code(&self, kind: &str, _hint: &str) -> io::Result<String> {
        Err(login_err(format!("the server asks for a {kind} code; run `westlake-connect --login` in a terminal")))
    }
    fn captcha(&self, _path: &std::path::Path) -> io::Result<String> {
        Err(login_err("the server asks for a captcha; run `westlake-connect --login` in a terminal"))
    }
}

#[derive(Debug)]
pub struct LoginOutcome {
    pub twfid: Secret,
    pub info: AuthInfo,
}

fn login_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg.into())
}

/// Fetches `login_auth.csp` only (no credentials). Used by `--probe` too.
pub async fn fetch_auth_info(http: &HttpsClient) -> io::Result<AuthInfo> {
    let r = http.send(Request::get("/por/login_auth.csp?apiversion=1")).await?;
    if r.status != 200 {
        return Err(io::Error::other(format!("login_auth.csp: HTTP {}", r.status)));
    }
    parse_login_auth(&r.text())
}

/// The full password login with optional second factor.
pub async fn login(
    http: &HttpsClient,
    username: &str,
    password: &Secret,
    prompt: &dyn Prompter,
    captcha_path: &std::path::Path,
) -> io::Result<LoginOutcome> {
    let info = fetch_auth_info(http).await?;
    if let Some(v) = &info.server_version {
        log::info!("server version {v}");
    }
    let mut twfid = info.twfid.clone();

    let mut rand_code = String::new();
    if info.captcha_required {
        let img = http.send(Request::get("/por/rand_code.csp?apiversion=1").twfid(&twfid).ua(UA_WINDOWS)).await?;
        crate::config::write_private(captcha_path, &img.body).map_err(|e| io::Error::other(e.to_string()))?;
        rand_code = prompt.captcha(captcha_path)?;
    }

    let enc = encrypt_password(password, info.csrf_code.as_ref(), &info.rsa_modulus_hex, info.rsa_exponent)?;
    let csrf = info.csrf_code.as_ref().map(|c| c.expose()).unwrap_or("");
    let form = [
        ("svpn_rand_code", rand_code.as_str()),
        ("mitm", ""),
        ("svpn_req_randcode", csrf),
        ("svpn_name", username),
        ("svpn_password", enc.as_str()),
    ];
    let r = http
        .send(
            Request::post("/por/login_psw.csp?anti_replay=1&encrypt=1&type=cs")
                .twfid(&twfid)
                .form(&form)
                .ua(UA_WINDOWS),
        )
        .await?;
    let body = r.text();
    let mut next = parse_login_result(&body);
    log::debug!("login_psw: {:?}", redact_next(&next));

    loop {
        match next {
            Next::Done(new) => {
                if let Some(t) = new {
                    twfid = Secret::new(t);
                }
                return Ok(LoginOutcome { twfid, info });
            }
            Next::Failed(msg) => return Err(login_err(format!("login failed: {msg}"))),
            Next::Unsupported(what) => return Err(login_err(format!("unsupported second factor: {what}"))),
            Next::Certificate => {
                return Err(login_err("the server asks for a client certificate, which is not supported"))
            }
            Next::Sms => {
                next = sms_step(http, &mut twfid, prompt).await?;
            }
            Next::Totp => {
                next = totp_step(http, &mut twfid, prompt).await?;
            }
        }
    }
}

async fn sms_step(http: &HttpsClient, twfid: &mut Secret, prompt: &dyn Prompter) -> io::Result<Next> {
    log::info!("the server asks for an SMS code");
    let r = http.send(Request::post("/por/login_sms.csp?apiversion=1").twfid(twfid).ua(UA_WINDOWS)).await?;
    let body = r.text();
    let phone = tag(&body, "USER_PHONE").unwrap_or("").to_string();
    let already_sent = body.contains("验证码已发送") || tag(&body, "SmsIsStillValid").is_some_and(|v| v != "0");
    if !already_sent {
        // Newer portals send the code only on request.
        let form = [("phone_number", ""), ("phone_index", "0")];
        let r2 = http.send(Request::post("/por/post_sms.csp").twfid(twfid).form(&form).ua(UA_WINDOWS)).await?;
        log::debug!("post_sms.csp: HTTP {}: {}", r2.status, server_message(&r2.text()));
    }
    let hint = if phone.is_empty() { String::new() } else { format!("sent to {phone}") };
    let code = prompt.code("SMS", &hint)?;
    let form = [("svpn_inputsms", code.trim())];
    let r =
        http.send(Request::post("/por/login_sms1.csp?apiversion=1").twfid(twfid).form(&form).ua(UA_WINDOWS)).await?;
    let body = r.text();
    if let Some(t) = tag(&body, "TwfID").filter(|s| !s.is_empty()) {
        *twfid = Secret::new(t);
    }
    if body.contains("Auth sms suc") || body.contains("欢迎访问") || tag(&body, "Result") == Some("1") {
        // A further factor may still follow.
        return Ok(match parse_login_result(&body) {
            Next::Sms | Next::Failed(_) => Next::Done(None),
            other => other,
        });
    }
    Err(login_err(format!("SMS code rejected: {}", server_message(&body))))
}

async fn totp_step(http: &HttpsClient, twfid: &mut Secret, prompt: &dyn Prompter) -> io::Result<Next> {
    log::info!("the server asks for a TOTP code");
    let code = prompt.code("TOTP", "from your authenticator app")?;
    let form = [("svpn_inputtoken", code.trim())];
    let mut r = http.send(Request::post("/por/login_token.csp").twfid(twfid).form(&form).ua(UA_WINDOWS)).await?;
    if r.status == 404 {
        // Newer portals use /auth/token with the twfid in the form.
        let tw = twfid.expose().to_string();
        let form = [("twfid", tw.as_str()), ("svpn_inputtoken", code.trim())];
        r = http.send(Request::post("/auth/token").twfid(twfid).form(&form).ua(UA_WINDOWS)).await?;
    }
    let body = r.text();
    if let Some(t) = tag(&body, "TwfID").filter(|s| !s.is_empty()) {
        *twfid = Secret::new(t);
    }
    if body.contains("suc") || tag(&body, "Result") == Some("1") {
        return Ok(match parse_login_result(&body) {
            Next::Totp | Next::Failed(_) => Next::Done(None),
            other => other,
        });
    }
    Err(login_err(format!("TOTP code rejected: {}", server_message(&body))))
}

fn redact_next(n: &Next) -> String {
    match n {
        Next::Done(_) => "Done".into(),
        other => format!("{other:?}"),
    }
}

/// Keeps the server-side session alive, like the official client does every
/// minute. `Ok(false)` means the endpoint does not exist on this server.
pub async fn update_session(http: &HttpsClient, twfid: &Secret) -> io::Result<bool> {
    let mut req = Request::get("/por/update_session.csp").twfid(twfid).ua(UA_LINUX);
    req.secret_query = Some(format!("twfid={}&apiversion=1", crate::https::urlencode(twfid.expose())));
    let r = http.send(req).await?;
    if r.status == 404 {
        return Ok(false);
    }
    if r.status != 200 {
        return Err(io::Error::other(format!("update_session: HTTP {}", r.status)));
    }
    let body = r.text();
    if tag(&body, "ErrorCode") == Some("1") || tag(&body, "Message") == Some("success") {
        Ok(true)
    } else {
        Err(io::Error::other(format!("update_session: {}", server_message(&body))))
    }
}

/// Ends the server session (best effort).
pub async fn logout(http: &HttpsClient, twfid: &Secret) -> io::Result<()> {
    let r = http.send(Request::get("/por/logout.csp?apiversion=1").twfid(twfid).ua(UA_WINDOWS)).await?;
    log::info!("logout: HTTP {}", r.status);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::traits::PublicKeyParts;
    use rsa::RsaPrivateKey;

    // Shape of a real M7.6.9 reply, values replaced.
    const LOGIN_AUTH: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Auth>
<ErrorCode>1</ErrorCode>
<Message>login auth success</Message>
<CSRF_RAND_CODE>1234567890</CSRF_RAND_CODE>
<TwfID>0123456789abcdef</TwfID> <!-- twfid from server -->
<RndImg>0</RndImg> <!-- image check -->
<SSLCipherSuite>
	<EC>AES128-SHA</EC>
</SSLCipherSuite>
<RSA_ENCRYPT_KEY>C0FFEE</RSA_ENCRYPT_KEY>
<RSA_ENCRYPT_EXP>65537</RSA_ENCRYPT_EXP>
<VPNVERSION>M7.6.9R1</VPNVERSION>
</Auth>"#;

    #[test]
    fn parses_login_auth() {
        let a = parse_login_auth(LOGIN_AUTH).unwrap();
        assert_eq!(a.twfid.expose(), "0123456789abcdef");
        assert_eq!(a.csrf_code.as_ref().unwrap().expose(), "1234567890");
        assert_eq!(a.rsa_modulus_hex, "C0FFEE");
        assert_eq!(a.rsa_exponent, 65537);
        assert!(!a.captcha_required);
        assert_eq!(a.tunnel_cipher_hint.as_deref(), Some("AES128-SHA"));
        assert_eq!(a.server_version.as_deref(), Some("M7.6.9R1"));
        assert!(!format!("{a:?}").contains("0123456789abcdef"));
    }

    #[test]
    fn password_encryption_roundtrip() {
        let mut rng = rand::thread_rng();
        let sk = RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let n_hex = sk.to_public_key().n().to_str_radix(16).to_uppercase();
        let pw = Secret::new("p@ss word");
        let csrf = Secret::new("1234567890");
        let hex_ct = encrypt_password(&pw, Some(&csrf), &n_hex, 65537).unwrap();
        assert_eq!(hex_ct.len(), 256); // 1024-bit modulus, lowercase hex
        assert!(hex_ct.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)));
        let plain = sk.decrypt(Pkcs1v15Encrypt, &hex::decode(&hex_ct).unwrap()).unwrap();
        assert_eq!(plain, b"p@ss word_1234567890");
        let plain = sk
            .decrypt(Pkcs1v15Encrypt, &hex::decode(encrypt_password(&pw, None, &n_hex, 65537).unwrap()).unwrap())
            .unwrap();
        assert_eq!(plain, b"p@ss word");
    }

    #[test]
    fn login_results() {
        assert_eq!(
            parse_login_result("<Auth><Result>1</Result><NextAuth>-1</NextAuth><TwfID>aaaa</TwfID></Auth>"),
            Next::Done(Some("aaaa".into()))
        );
        assert_eq!(parse_login_result("<Auth><Result>1</Result></Auth>"), Next::Done(None));
        assert_eq!(parse_login_result("<Auth><NextService>auth/sms</NextService></Auth>"), Next::Sms);
        assert_eq!(parse_login_result("<Auth><NextAuth>2</NextAuth></Auth>"), Next::Sms);
        assert_eq!(parse_login_result("<Auth><NextService>auth/token</NextService></Auth>"), Next::Totp);
        assert_eq!(parse_login_result("<Auth><NextAuth>7</NextAuth></Auth>"), Next::Totp);
        assert_eq!(parse_login_result("<Auth><NextAuth>0</NextAuth></Auth>"), Next::Certificate);
        assert!(matches!(parse_login_result("<Auth><NextAuth>9</NextAuth></Auth>"), Next::Unsupported(_)));
        assert_eq!(
            parse_login_result(
                "<Auth><Result>0</Result><Message>用户名或密码错误</Message><ErrorCode>20021</ErrorCode></Auth>"
            ),
            Next::Failed("用户名或密码错误 (ErrorCode 20021)".into())
        );
    }
}
