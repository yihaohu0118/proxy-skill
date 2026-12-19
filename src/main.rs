use std::io::{self, BufRead, IsTerminal, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use westlake_connect::auth::{self, NoPrompt, Prompter};
use westlake_connect::config::{self, Config, Session};
use westlake_connect::engine::{self, Engine, EngineSettings};
use westlake_connect::https::HttpsClient;
use westlake_connect::legacy_tls::{CipherSuite, ClientConfig, Verify};
use westlake_connect::policy::Policy;
use westlake_connect::proxy::{self, Dialer};
use westlake_connect::secret::Secret;
use westlake_connect::tunnel;

/// Headless EasyConnect (Sangfor SSL VPN) client with local SOCKS5/HTTP proxies.
///
/// Typical use: `westlake-connect --login --socks` (log in, then serve SOCKS5 on
/// 127.0.0.1:1080 until Ctrl-C). Settings live in ~/.config/westlake-connect/.
#[derive(Parser, Debug)]
#[command(name = "westlake-connect", version, about, long_about = None)]
struct Cli {
    /// Log in interactively (username, password, SMS/TOTP code) and save the session.
    #[arg(long)]
    login: bool,

    /// With --login: also store the password in config.json (mode 600) so the
    /// client can log in again by itself when the server drops the session.
    #[arg(long)]
    save_password: bool,

    /// Serve a SOCKS5 proxy [default address: 127.0.0.1:1080].
    #[arg(long, value_name = "ADDR", num_args = 0..=1, default_missing_value = "127.0.0.1:1080")]
    socks: Option<String>,

    /// Serve an HTTP proxy [default address: 127.0.0.1:8080].
    #[arg(long, value_name = "ADDR", num_args = 0..=1, default_missing_value = "127.0.0.1:8080")]
    http: Option<String>,

    /// VPN server (host or host:port). Default: config.json, else vpn.westlake.edu.cn.
    #[arg(long, value_name = "HOST")]
    server: Option<String>,

    /// VPN username. Default: config.json, else asked.
    #[arg(short, long)]
    username: Option<String>,

    /// Send this CIDR or domain suffix through the tunnel (repeatable; replaces
    /// the configured list). `*` sends everything. Default: 10.0.0.0/8.
    #[arg(long = "route", value_name = "CIDR|DOMAIN")]
    routes: Vec<String>,

    /// Connect destinations outside --route directly instead of refusing them.
    #[arg(long)]
    direct: bool,

    /// Intranet DNS server for names matched by --route (repeatable).
    /// Default: the servers the VPN announces.
    #[arg(long = "dns", value_name = "IP")]
    dns: Vec<Ipv4Addr>,

    /// Cipher suite for the tunnel: AES128-SHA, RC4-SHA or AES256-SHA.
    /// Default: what the server announces.
    #[arg(long, value_name = "NAME")]
    tunnel_cipher: Option<String>,

    /// Do not verify the server certificate (only for servers with a private CA).
    #[arg(long)]
    insecure: bool,

    /// End the server session and delete the saved session.
    #[arg(long)]
    logout: bool,

    /// Check the server without credentials: read its login settings and do a
    /// TLS handshake with the tunnel endpoint. Sends no login data.
    #[arg(long)]
    probe: bool,

    /// Connect to HOST:PORT through the local SOCKS5 proxy and relay
    /// stdin/stdout (for ssh: ProxyCommand westlake-connect --pipe %h:%p).
    #[arg(long, value_name = "HOST:PORT")]
    pipe: Option<String>,

    /// SOCKS5 proxy used by --pipe.
    #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:1080")]
    via: String,

    /// More logging (-v debug, -vv trace).
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

fn init_logging(verbose: u8, quiet: bool) {
    let ours = match (quiet, verbose) {
        (true, 0) => "warn",
        (_, 0) => "info",
        (_, 1) => "debug",
        _ => "trace",
    };
    let filter = format!("warn,westlake_connect={ours}");
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(filter))
        .format_timestamp_secs()
        .format_target(false)
        .init();
}

struct TtyPrompt;

impl Prompter for TtyPrompt {
    fn code(&self, kind: &str, hint: &str) -> io::Result<String> {
        let hint = if hint.is_empty() { String::new() } else { format!(" ({hint})") };
        let c = ask_line(&format!("{kind} code{hint}: "))?;
        if c.is_empty() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "no code entered"));
        }
        Ok(c)
    }

    fn captcha(&self, path: &Path) -> io::Result<String> {
        eprintln!("The server wants a captcha. The image is saved at {}", path.display());
        ask_line("Captcha: ")
    }
}

fn ask_line(prompt: &str) -> io::Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut s = String::new();
    io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

fn apply_cli(cfg: &mut Config, cli: &Cli) {
    if let Some(s) = &cli.server {
        cfg.server = s.clone();
    }
    if let Some(u) = &cli.username {
        cfg.username = Some(u.clone());
    }
    if !cli.routes.is_empty() {
        cfg.routes = cli.routes.clone();
    }
    if cli.direct {
        cfg.direct_others = true;
    }
    if !cli.dns.is_empty() {
        cfg.dns_servers = cli.dns.iter().map(|d| d.to_string()).collect();
    }
    if let Some(c) = &cli.tunnel_cipher {
        cfg.tunnel_cipher = Some(c.clone());
    }
    if cli.insecure {
        cfg.insecure_skip_verify = true;
    }
}

fn parse_cipher(cfg: &Config) -> Result<Option<CipherSuite>> {
    match cfg.tunnel_cipher.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(n) => Ok(Some(CipherSuite::from_name(n).ok_or_else(|| anyhow!("unknown tunnel cipher {n}"))?)),
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    init_logging(cli.verbose, cli.pipe.is_some());
    if let Err(e) = run(cli).await {
        log::error!("{e:#}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    if let Some(target) = &cli.pipe {
        return pipe(target, &cli.via).await;
    }

    let cfg_path = config::config_path();
    let mut cfg = config::load_config(&cfg_path)?;
    apply_cli(&mut cfg, &cli);
    let cipher = parse_cipher(&cfg)?;
    let policy = Policy::new(&cfg.routes, cfg.direct_others).map_err(|e| anyhow!(e))?;

    if cli.probe {
        return probe(&cfg, cipher).await;
    }
    if cli.logout {
        return logout(&cfg).await;
    }
    if !cli.login && cli.socks.is_none() && cli.http.is_none() {
        bail!("nothing to do: use --login, --socks and/or --http (see --help)");
    }

    let interactive = io::stdin().is_terminal();
    let prompter: Arc<dyn Prompter> = if interactive { Arc::new(TtyPrompt) } else { Arc::new(NoPrompt) };
    let http = HttpsClient::new(&cfg.server, cfg.insecure_skip_verify)?;
    let session_path = config::session_path();

    // A password typed at --login stays in memory (never on disk unless
    // --save-password) so the engine can log in again if the server drops us.
    let mut typed_password: Option<Secret> = None;
    let session = if cli.login {
        let username = match cfg.username.clone().filter(|u| !u.is_empty()) {
            Some(u) => u,
            None if interactive => ask_line("Username: ")?,
            None => bail!("no username: pass --username or run in a terminal"),
        };
        if username.is_empty() {
            bail!("no username given");
        }
        let password = match cfg.password.clone().filter(|p| !p.is_empty()) {
            Some(p) => {
                log::info!("using the password saved in {}", cfg_path.display());
                p
            }
            None if interactive => Secret::new(rpassword::prompt_password(format!("Password for {username}: "))?),
            None => bail!("no password: run --login in a terminal"),
        };
        let out =
            auth::login(&http, &username, &password, prompter.as_ref(), &config::config_dir().join("captcha.img"))
                .await
                .context("login")?;
        let session = Session {
            server: cfg.server.clone(),
            username: username.clone(),
            twfid: out.twfid,
            created_at: engine::now_secs(),
        };
        config::save_session(&session_path, &session)?;
        log::info!("logged in as {username}; session saved to {}", session_path.display());
        let changed = cfg.username.as_deref() != Some(username.as_str());
        cfg.username = Some(username);
        if cli.save_password {
            cfg.password = Some(password.clone());
        }
        typed_password = Some(password);
        if changed || cli.save_password {
            // Store CLI overrides only for username/password; keep the rest as loaded.
            let mut on_disk = config::load_config(&cfg_path)?;
            on_disk.username = cfg.username.clone();
            if cli.save_password {
                on_disk.password = cfg.password.clone();
            }
            config::save_config(&cfg_path, &on_disk)?;
            if cli.save_password {
                log::info!("password saved in {} (mode 600)", cfg_path.display());
            }
        }
        session
    } else {
        match config::load_session(&session_path).filter(|s| s.server == cfg.server) {
            Some(s) => {
                log::info!("using saved session for {} from {}", s.username, session_path.display());
                s
            }
            None => {
                let (Some(u), Some(p)) = (cfg.username.clone(), cfg.password.clone()) else {
                    bail!("not logged in: run `westlake-connect --login --socks`");
                };
                let out =
                    auth::login(&http, &u, &p, prompter.as_ref(), &config::config_dir().join("captcha.img")).await?;
                let s = Session {
                    server: cfg.server.clone(),
                    username: u,
                    twfid: out.twfid,
                    created_at: engine::now_secs(),
                };
                config::save_session(&session_path, &s)?;
                s
            }
        }
    };

    if cli.socks.is_none() && cli.http.is_none() {
        eprintln!("Logged in. Start the proxy with: westlake-connect --socks");
        return Ok(());
    }

    let (stack_tx, stack_rx) = watch::channel(None);
    let dialer = Arc::new(Dialer::new(stack_rx, Arc::new(policy)));
    let mut servers = Vec::new();
    if let Some(addr) = &cli.socks {
        let l = bind(addr).await?;
        log::info!("SOCKS5 proxy on {}", l.local_addr()?);
        servers.push(tokio::spawn(proxy::socks5::serve(l, dialer.clone())));
    }
    if let Some(addr) = &cli.http {
        let l = bind(addr).await?;
        log::info!("HTTP proxy on {}", l.local_addr()?);
        servers.push(tokio::spawn(proxy::http::serve(l, dialer.clone())));
    }
    log::info!(
        "routes: {}{}",
        cfg.routes.join(", "),
        if cfg.direct_others { " (others direct)" } else { " (others refused)" }
    );

    let dns: Vec<Ipv4Addr> = cfg.dns_servers.iter().filter_map(|d| d.parse().ok()).collect();
    let settings = EngineSettings {
        server: cfg.server.clone(),
        username: session.username.clone(),
        password: cfg.password.clone().or(typed_password),
        insecure: cfg.insecure_skip_verify,
        tunnel_cipher: cipher,
        dns_servers: dns,
        prompter,
    };
    let eng = Engine::new(settings, session, stack_tx)?;
    let result = tokio::select! {
        r = eng.run() => r.map_err(anyhow::Error::from),
        _ = shutdown_signal() => {
            log::info!("shutting down");
            Ok(())
        }
    };
    for s in servers {
        s.abort();
    }
    result
}

async fn bind(addr: &str) -> Result<TcpListener> {
    let sa: SocketAddr = addr.parse().with_context(|| format!("bad listen address {addr}"))?;
    if !sa.ip().is_loopback() {
        log::warn!("listening on {sa}: the proxy has no authentication, anyone who can reach it can use your VPN");
    }
    TcpListener::bind(sa).await.with_context(|| format!("cannot listen on {sa}"))
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async { match term.as_mut() { Some(t) => { t.recv().await; } None => std::future::pending::<()>().await } } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn logout(cfg: &Config) -> Result<()> {
    let path = config::session_path();
    match config::load_session(&path) {
        Some(s) => {
            let http = HttpsClient::new(&s.server, cfg.insecure_skip_verify)?;
            if let Err(e) = auth::logout(&http, &s.twfid).await {
                log::warn!("logout request failed: {e}");
            }
            config::remove_session(&path);
            eprintln!("Session removed.");
        }
        None => eprintln!("No saved session."),
    }
    Ok(())
}

/// Credential-free server check.
async fn probe(cfg: &Config, forced: Option<CipherSuite>) -> Result<()> {
    let http = HttpsClient::new(&cfg.server, cfg.insecure_skip_verify)?;
    println!("server: {}:{}", http.host, http.port);
    let mut hint = None;
    match auth::fetch_auth_info(&http).await {
        Ok(info) => {
            println!("  version:          {}", info.server_version.as_deref().unwrap_or("?"));
            println!("  tunnel cipher:    {}", info.tunnel_cipher_hint.as_deref().unwrap_or("(not announced)"));
            println!("  captcha:          {}", if info.captcha_required { "required" } else { "no" });
            println!("  CSRF code:        {}", if info.csrf_code.is_some() { "yes" } else { "no" });
            println!("  (SMS/TOTP is only known after the password step)");
            hint = info.tunnel_cipher_hint.as_deref().and_then(CipherSuite::from_name);
        }
        Err(e) => println!("  login_auth.csp failed: {e}"),
    }
    match http.handshake_session_id().await {
        Ok(sid) if sid.len() >= 16 => println!("  HTTPS session id: {} bytes (token derivation possible)", sid.len()),
        Ok(sid) => println!("  HTTPS session id: only {} bytes; the tunnel token cannot be derived", sid.len()),
        Err(e) => println!("  HTTPS session id: {e}"),
    }
    let suites = engine::tunnel_suites(forced, hint);
    let verify = if cfg.insecure_skip_verify {
        Verify::Insecure
    } else {
        Verify::WebPki { server_name: http.host.clone(), extra_intermediates: http.intermediates() }
    };
    let ep = tunnel::Endpoint {
        host: http.host.clone(),
        port: http.port,
        tls: Arc::new(ClientConfig::tunnel(b"L3IP", suites.clone(), verify)),
    };
    println!(
        "tunnel TLS handshake (session id L3IP, offering {}):",
        suites.iter().map(|s| s.name()).collect::<Vec<_>>().join(", ")
    );
    match tunnel::open_tls(&ep).await {
        Ok(tls) => {
            println!("  ok: {} {}", tunnel::tls_version_name(tls.info.version), tls.info.suite.name());
            for (i, der) in tls.info.peer_certs.iter().enumerate() {
                if let Ok(c) = <x509_cert::Certificate as x509_cert::der::Decode>::from_der(der) {
                    println!(
                        "  certificate[{i}]: {} (issuer: {})",
                        c.tbs_certificate.subject, c.tbs_certificate.issuer
                    );
                }
            }
            println!(
                "  certificate check: {}",
                if cfg.insecure_skip_verify { "skipped (--insecure)" } else { "chain and name verified" }
            );
            let (_r, mut w) = tls.into_split();
            let _ = w.shutdown().await;
        }
        Err(e) => println!("  failed: {e}"),
    }
    Ok(())
}

/// stdin/stdout <-> SOCKS5 CONNECT, for ssh ProxyCommand.
async fn pipe(target: &str, via: &str) -> Result<()> {
    let (host, port) = target.rsplit_once(':').ok_or_else(|| anyhow!("--pipe wants HOST:PORT"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port.parse().context("bad port")?;
    let mut s = TcpStream::connect(via)
        .await
        .with_context(|| format!("cannot reach the SOCKS5 proxy at {via}; is `westlake-connect --socks` running?"))?;
    s.set_nodelay(true)?;
    s.write_all(&[5, 1, 0]).await?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    if r != [5, 0] {
        bail!("SOCKS5 proxy refused the handshake");
    }
    let mut req = vec![5, 1, 0];
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            req.push(1);
            req.extend_from_slice(&v4.octets());
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            req.push(4);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                bail!("host name too long");
            }
            req.push(3);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    let skip = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            l[0] as usize + 2
        }
        _ => bail!("bad SOCKS5 reply"),
    };
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).await?;
    if head[1] != 0 {
        bail!("SOCKS5 proxy could not connect to {target} (reply {:#04x}; see the proxy's log)", head[1]);
    }
    let (mut sr, mut sw) = s.into_split();
    let up = tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let _ = tokio::io::copy(&mut stdin, &mut sw).await;
        let _ = sw.shutdown().await;
    });
    // The pipe ends when the remote side closes; ssh then closes stdin.
    let mut stdout = tokio::io::stdout();
    let _ = tokio::io::copy(&mut sr, &mut stdout).await;
    let _ = stdout.flush().await;
    up.abort();
    Ok(())
}
