//! Config and session files under `~/.config/westlake-connect/`.
//!
//! Both files may hold secrets (password, TWFID), so the directory is created
//! with mode 700 and the files with mode 600. Writes go to a temporary file
//! that is renamed into place, so a crash never leaves a half-written file.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::secret::Secret;

pub const DEFAULT_SERVER: &str = "vpn.westlake.edu.cn";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// VPN server, `host` or `host:port`.
    pub server: String,
    pub username: Option<String>,
    /// Optional. When present, the client can log in again on its own after the
    /// server drops the session (unless the server asks for an SMS/TOTP code).
    pub password: Option<Secret>,
    /// Destinations sent through the tunnel. Entries are CIDRs (`10.0.0.0/8`) or
    /// domain suffixes (`.example.edu.cn`, `host.example.edu.cn`); `*` means all.
    pub routes: Vec<String>,
    /// What to do with destinations outside `routes`: `false` refuses them,
    /// `true` connects to them directly from this machine.
    pub direct_others: bool,
    /// DNS servers inside the intranet for names matched by `routes`. Empty means
    /// use the servers the VPN announces, then the system resolver.
    pub dns_servers: Vec<String>,
    /// Override the cipher suite offered on the tunnel (`AES128-SHA` or
    /// `RC4-SHA`). Empty means follow the server's `SSLCipherSuite` hint.
    pub tunnel_cipher: Option<String>,
    /// Skip X.509 verification of the VPN server. Only for servers with a
    /// private CA; off by default.
    pub insecure_skip_verify: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            server: DEFAULT_SERVER.to_string(),
            username: None,
            password: None,
            routes: vec!["10.0.0.0/8".to_string()],
            direct_others: false,
            dns_servers: Vec::new(),
            tunnel_cipher: None,
            insecure_skip_verify: false,
        }
    }
}

/// What a successful login leaves behind. `twfid` is the server session cookie
/// and is as sensitive as the password while it is valid.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub server: String,
    pub username: String,
    pub twfid: Secret,
    /// Unix seconds.
    pub created_at: u64,
}

pub fn config_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("WESTLAKE_CONNECT_HOME") {
        return PathBuf::from(dir);
    }
    let base =
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute()).unwrap_or_else(|| {
            let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
            home.join(".config")
        });
    base.join("westlake-connect")
}

pub fn config_path() -> PathBuf {
    config_dir().join("config.json")
}

pub fn session_path() -> PathBuf {
    config_dir().join("session.json")
}

pub fn load_config(path: &Path) -> anyhow::Result<Config> {
    match fs::read_to_string(path) {
        Ok(s) => {
            warn_if_loose(path);
            serde_json::from_str(&s).map_err(|e| anyhow::anyhow!(format!("{}: {e}", path.display())))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(anyhow::anyhow!(format!("{}: {e}", path.display()))),
    }
}

pub fn save_config(path: &Path, cfg: &Config) -> anyhow::Result<()> {
    let json = serde_json::to_string_pretty(cfg).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    write_private(path, json.as_bytes())
}

pub fn load_session(path: &Path) -> Option<Session> {
    let s = fs::read_to_string(path).ok()?;
    warn_if_loose(path);
    serde_json::from_str(&s).ok()
}

pub fn save_session(path: &Path, s: &Session) -> anyhow::Result<()> {
    let json = serde_json::to_string_pretty(s).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    write_private(path, json.as_bytes())
}

pub fn remove_session(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Write `data` to `path` with mode 600 (parent dir 700), atomically.
pub fn write_private(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    let dir = path.parent().ok_or_else(|| anyhow::anyhow!("bad path"))?;
    create_private_dir(dir)?;
    let tmp =
        dir.join(format!(".{}.tmp{}", path.file_name().and_then(|n| n.to_str()).unwrap_or("file"), std::process::id()));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let _ = fs::remove_file(&tmp);
        let mut f = opts.open(&tmp).map_err(|e| anyhow::anyhow!(format!("{}: {e}", tmp.display())))?;
        f.write_all(data).map_err(|e| anyhow::anyhow!(e.to_string()))?;
        f.sync_all().ok();
    }
    fs::rename(&tmp, path).map_err(|e| anyhow::anyhow!(format!("{}: {e}", path.display())))?;
    set_mode(path, 0o600);
    Ok(())
}

fn create_private_dir(dir: &Path) -> anyhow::Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!(format!("{}: {e}", dir.display())))?;
        set_mode(dir, 0o700);
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

#[cfg(unix)]
fn warn_if_loose(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        if meta.permissions().mode() & 0o077 != 0 {
            log::warn!("{} is readable by other users; run: chmod 600 {}", path.display(), path.display());
        }
    }
}

#[cfg(not(unix))]
fn warn_if_loose(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_files_are_0600() {
        let dir = std::env::temp_dir().join(format!("wlc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("sub").join("session.json");
        let s = Session {
            server: "vpn.example.edu".into(),
            username: "u".into(),
            twfid: Secret::new("0123456789abcdef"),
            created_at: 1,
        };
        save_session(&path, &s).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        }
        let back = load_session(&path).unwrap();
        assert_eq!(back.twfid.expose(), "0123456789abcdef");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_defaults_and_partial_json() {
        let c: Config = serde_json::from_str(r#"{"username":"alice"}"#).unwrap();
        assert_eq!(c.server, DEFAULT_SERVER);
        assert_eq!(c.routes, vec!["10.0.0.0/8"]);
        assert!(c.password.is_none());
        assert!(!format!("{c:?}").contains("alice-password"));
    }
}
