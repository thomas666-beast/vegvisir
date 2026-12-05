use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::{
    fs,
    io::{BufReader, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::{sleep, timeout},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, version::TLS13},
};
use tokio_socks::tcp::Socks5Stream;
use tracing::{debug, info, warn};
use vegvisir_proto::{
    Replay, Request, decode_v2,
    keys::{self, KeyStore, to_hex},
    profile::Profile,
    session::{STATUS_FAILED, STATUS_OK, STATUS_TIMEOUT, relay},
};

const STEP: Duration = Duration::from_secs(10);
const CONNECT: Duration = Duration::from_secs(60);
const IDLE: Duration = Duration::from_secs(600);
const DECOY_IDLE: Duration = Duration::from_secs(60);
const STATUS_DENIED: u8 = 2;
const MAX_CONNS: usize = 1024;

#[derive(Parser)]
#[command(name = "vegvisir-server", version, about = "Vegvisir tunnel server")]
struct Cli {
    /// Data directory (certificate, key, clients.db)
    #[arg(long, global = true, default_value = "vegvisir-data")]
    dir: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the certificate and data directory
    Init {
        /// Name or IP address clients will use to reach this server
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 443)]
        port: u16,
        #[arg(long)]
        force: bool,
    },
    /// Create a client key and write its profile file
    AddClient {
        name: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// List clients
    List,
    /// Revoke a client (effective on its next connection)
    Revoke { name: String },
    /// Run the server
    Run {
        #[arg(long, default_value = "0.0.0.0:443")]
        listen: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:9050")]
        tor: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:8080")]
        decoy: SocketAddr,
        /// Where traffic leaves: tor (anonymising), direct (no anonymity), i2p (.i2p names only), or relay (forward everything to the Vegvisir server given by --relay)
        #[arg(long, value_enum, default_value_t = ExitKind::Tor)]
        exit: ExitKind,
        /// SOCKS5 address of the I2P router (used with --exit i2p)
        #[arg(long, default_value = "127.0.0.1:4447")]
        i2p: SocketAddr,
        /// Next Vegvisir server (used with --exit relay): every tunnel is forwarded there
        #[arg(long = "relay")]
        relay_to: Option<SocketAddr>,
    },
}

fn cert_path(d: &Path) -> PathBuf {
    d.join("cert.pem")
}
fn key_path(d: &Path) -> PathBuf {
    d.join("key.pem")
}
fn db_path(d: &Path) -> PathBuf {
    d.join("clients.db")
}
fn conf_path(d: &Path) -> PathBuf {
    d.join("server.conf")
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(path)
        .with_context(|| format!("cannot write {}", path.display()))?;
    f.write_all(data)?;
    Ok(())
}

fn init(dir: &Path, host: &str, port: u16, force: bool) -> Result<()> {
    if cert_path(dir).exists() && !force {
        bail!("already initialised; --force replaces the certificate and invalidates all profiles");
    }
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let ck = rcgen::generate_simple_self_signed(vec![host.to_string()])?;
    write_private(&cert_path(dir), ck.cert.pem().as_bytes())?;
    write_private(&key_path(dir), ck.key_pair.serialize_pem().as_bytes())?;
    write_private(
        &conf_path(dir),
        format!("host={host}\nport={port}\n").as_bytes(),
    )?;
    println!("initialised {} for {host}:{port}", dir.display());
    println!(
        "next: vegvisir-server --dir {} add-client NAME",
        dir.display()
    );
    Ok(())
}

fn read_conf(dir: &Path) -> Result<(String, u16)> {
    let text = fs::read_to_string(conf_path(dir)).context("not initialised; run `init` first")?;
    let (mut host, mut port) = (None, None);
    for l in text.lines() {
        match l.split_once('=') {
            Some(("host", v)) => host = Some(v.trim().to_string()),
            Some(("port", v)) => port = Some(v.trim().parse::<u16>()?),
            _ => {}
        }
    }
    Ok((
        host.context("server.conf: missing host")?,
        port.context("server.conf: missing port")?,
    ))
}

fn add_client(dir: &Path, name: &str, out: Option<PathBuf>) -> Result<()> {
    let (host, port) = read_conf(dir)?;
    let cert_pem = fs::read_to_string(cert_path(dir))?;
    let out = out.unwrap_or_else(|| PathBuf::from(format!("{name}.vegvisir")));
    if out.exists() {
        bail!("{} already exists", out.display());
    }
    let key = keys::add_client(&db_path(dir), name)?;
    let profile = Profile {
        bridge: None,
        server: format!("{host}:{port}"),
        sni: host,
        id: key.id,
        secret: key.secret,
        cert_pem,
    };
    write_private(&out, profile.render().as_bytes())?;
    println!(
        "client {name} created; profile written to {}",
        out.display()
    );
    println!("this file contains the client's secret: transfer it over a trusted channel");
    Ok(())
}

fn list(dir: &Path) -> Result<()> {
    let mut out = std::io::stdout().lock();
    for k in keys::list(&db_path(dir))? {
        let status = if k.revoked { "revoked" } else { "active" };
        if writeln!(out, "{:<32} {}  {}", k.name, to_hex(&k.id), status).is_err() {
            break;
        }
    }
    Ok(())
}

fn revoke(dir: &Path, name: &str) -> Result<()> {
    if keys::revoke(&db_path(dir), name)? {
        println!("client {name} revoked");
        Ok(())
    } else {
        bail!("no client named {name}")
    }
}

fn denied_v4(v: Ipv4Addr) -> bool {
    let o = v.octets();
    v.is_loopback()
        || v.is_private()
        || v.is_link_local()
        || v.is_unspecified()
        || v.is_broadcast()
        || v.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

fn denied_v6(v: Ipv6Addr) -> bool {
    if let Some(m) = v.to_ipv4_mapped() {
        return denied_v4(m);
    }
    let s = v.segments();
    v.is_loopback()
        || v.is_unspecified()
        || v.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
}

fn is_denied(host: &str, port: u16) -> bool {
    if port == 0 {
        return true;
    }
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
    {
        return true;
    }
    match h.parse::<IpAddr>() {
        Ok(IpAddr::V4(v)) => denied_v4(v),
        Ok(IpAddr::V6(v)) => denied_v6(v),
        Err(_) => false,
    }
}

// server/src/main.rs
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum ExitKind {
    Tor,
    Direct,
    I2p,
    Relay,
}

fn denied_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => denied_v4(v),
        IpAddr::V6(v) => denied_v6(v),
    }
}

async fn direct_connect(
    host: &str,
    port: u16,
    deny: impl Fn(IpAddr) -> bool,
) -> std::io::Result<TcpStream> {
    let all: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    let ok: Vec<SocketAddr> = all.iter().copied().filter(|a| !deny(a.ip())).collect();
    if ok.is_empty() {
        return Err(if all.is_empty() {
            std::io::Error::other("name has no addresses")
        } else {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "only private addresses",
            )
        });
    }
    let mut last = std::io::Error::other("no address");
    for a in ok {
        match TcpStream::connect(a).await {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn is_i2p_name(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h.len() > 4 && h.ends_with(".i2p")
}

#[derive(Clone, Copy)]
enum Exit {
    Tor(SocketAddr),
    Direct,
    I2p(SocketAddr),
    Relay(SocketAddr),
}

impl Exit {
    async fn connect(&self, host: &str, port: u16) -> std::io::Result<TcpStream> {
        match self {
            Exit::Tor(proxy) => Socks5Stream::connect(*proxy, (host, port))
                .await
                .map(|s| s.into_inner())
                .map_err(std::io::Error::other),
            Exit::Direct => direct_connect(host, port, denied_ip).await,
            Exit::Relay(next) => TcpStream::connect(*next).await.inspect(|s| {
                let _ = s.set_nodelay(true);
            }),
            Exit::I2p(proxy) => {
                if !is_i2p_name(host) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "only .i2p names are allowed",
                    ));
                }
                Socks5Stream::connect(*proxy, (host, port))
                    .await
                    .map(|s| s.into_inner())
                    .map_err(std::io::Error::other)
            }
        }
    }
}

struct Cfg {
    exit: Exit,
    decoy: SocketAddr,
}

async fn fallback<S>(tls: S, raw: Vec<u8>, decoy: SocketAddr)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(Ok(mut d)) = timeout(STEP, TcpStream::connect(decoy)).await else {
        return;
    };
    if d.write_all(&raw).await.is_err() {
        return;
    }
    let _ = relay(tls, d, DECOY_IDLE).await;
}

async fn reply<S: AsyncWrite + Unpin>(tls: &mut S, code: u8) {
    let _ = tls.write_all(&[code]).await;
    let _ = tls.shutdown().await;
}

async fn tunnel<S>(mut tls: S, req: Request, exit: Exit)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let id = to_hex(&req.client_id);
    if !matches!(exit, Exit::Relay(_)) && is_denied(&req.host, req.port) {
        info!(client = %id, "destination denied");
        reply(&mut tls, STATUS_DENIED).await;
        return;
    }
    let up = match timeout(CONNECT, exit.connect(&req.host, req.port)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            debug!(client = %id, "exit connect failed: {e}");
            let code = if e.kind() == std::io::ErrorKind::PermissionDenied {
                STATUS_DENIED
            } else {
                STATUS_FAILED
            };
            reply(&mut tls, code).await;
            return;
        }
        Err(_) => {
            reply(&mut tls, STATUS_TIMEOUT).await;
            return;
        }
    };
    if tls.write_all(&[STATUS_OK]).await.is_err() {
        return;
    }
    info!(client = %id, "tunnel open");
    let r = relay(tls, up, IDLE).await;
    debug!(client = %id, "tunnel closed: {r:?}");
}

async fn handle(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    store: Arc<KeyStore>,
    replay: Arc<Replay>,
    cfg: Arc<Cfg>,
) {
    let _ = tcp.set_nodelay(true);
    let mut tls = match timeout(STEP, acceptor.accept(tcp)).await {
        Ok(Ok(t)) => t,
        _ => return,
    };
    let mut raw = Vec::new();
    let res = timeout(STEP, decode_v2(&mut tls, &mut raw, &store, &replay)).await;
    match res {
        Ok(Ok(req)) => tunnel(tls, req, cfg.exit).await,
        other => {
            if let Ok(Err(e)) = &other {
                debug!("rejected: {e}");
            }
            fallback(tls, raw, cfg.decoy).await;
        }
    }
}

async fn run(
    dir: &Path,
    listen: SocketAddr,
    tor: SocketAddr,
    decoy: SocketAddr,
    exit_kind: ExitKind,
    i2p: SocketAddr,
    relay_to: Option<SocketAddr>,
) -> Result<()> {
    let certs = rustls_pemfile::certs(&mut BufReader::new(fs::File::open(cert_path(dir))?))
        .collect::<std::io::Result<Vec<_>>>()?;
    let key = rustls_pemfile::private_key(&mut BufReader::new(fs::File::open(key_path(dir))?))?
        .context("no private key in key.pem")?;
    let mut tls_cfg = ServerConfig::builder_with_protocol_versions(&[&TLS13])
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let store = Arc::new(KeyStore::open(db_path(dir))?);
    let replay = Arc::new(Replay::new());
    let exit = match exit_kind {
        ExitKind::Tor => Exit::Tor(tor),
        ExitKind::I2p => Exit::I2p(i2p),
        ExitKind::Relay => {
            let next = relay_to.context("--exit relay needs --relay HOST:PORT")?;
            info!("relay exit: every tunnel is forwarded to {next}");
            Exit::Relay(next)
        }
        ExitKind::Direct => {
            warn!("direct exit: traffic leaves from this server's own IP, no anonymity");
            Exit::Direct
        }
    };
    let cfg = Arc::new(Cfg { exit, decoy });
    let limit = Arc::new(Semaphore::new(MAX_CONNS));

    let listener = TcpListener::bind(listen).await?;
    info!("listening on {listen}, exit {exit_kind:?}, tor {tor}, decoy {decoy}");
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("shutting down");
                return Ok(());
            }
            acc = listener.accept() => {
                let (tcp, _) = match acc {
                    Ok(x) => x,
                    Err(e) => {
                        warn!("accept failed: {e}");
                        sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
                let (a, s, r, c) = (acceptor.clone(), store.clone(), replay.clone(), cfg.clone());
                tokio::spawn(async move {
                    handle(tcp, a, s, r, c).await;
                    drop(permit);
                });
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Init { host, port, force } => init(&cli.dir, &host, port, force),
        Cmd::AddClient { name, out } => add_client(&cli.dir, &name, out),
        Cmd::List => list(&cli.dir),
        Cmd::Revoke { name } => revoke(&cli.dir, &name),
        Cmd::Run {
            listen,
            tor,
            decoy,
            exit,
            i2p,
            relay_to,
        } => run(&cli.dir, listen, tor, decoy, exit, i2p, relay_to).await,
    }
}

#[cfg(test)]
mod tests {
    use super::is_denied;

    #[test]
    fn private_and_local_destinations_are_denied() {
        for h in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.5",
            "172.16.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "localhost",
            "LOCALHOST.",
            "printer.local",
            "db.internal",
            "224.0.0.1",
        ] {
            assert!(is_denied(h, 80), "{h} should be denied");
        }
        assert!(is_denied("example.com", 0));
    }

    #[test]
    fn public_destinations_are_allowed() {
        for h in ["example.com", "8.8.8.8", "2606:4700::1111", "abc.onion"] {
            assert!(!is_denied(h, 443), "{h} should be allowed");
        }
    }
}

#[cfg(test)]
mod direct_tests {
    use super::{Exit, direct_connect};
    use std::io::ErrorKind;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn relay_exit_ignores_requested_destination() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let accept = tokio::spawn(async move { l.accept().await.unwrap().0 });
        let s = Exit::Relay(addr)
            .connect("anything.invalid", 1)
            .await
            .unwrap();
        assert_eq!(s.peer_addr().unwrap(), addr);
        accept.await.unwrap();
    }

    #[tokio::test]
    async fn direct_refuses_names_that_resolve_to_private_addresses() {
        let e = Exit::Direct.connect("localhost", 80).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn direct_refuses_private_literal_addresses() {
        let e = Exit::Direct.connect("127.0.0.1", 80).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn direct_connects_when_the_filter_allows_it() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { l.accept().await.is_ok() });
        direct_connect("127.0.0.1", port, |_| false).await.unwrap();
        assert!(accept.await.unwrap());
    }

    #[tokio::test]
    async fn direct_reports_failure_for_a_closed_port() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let e = direct_connect("127.0.0.1", port, |_| false)
            .await
            .unwrap_err();
        assert_ne!(e.kind(), ErrorKind::PermissionDenied);
    }
}

#[cfg(test)]
mod i2p_tests {
    use super::{Exit, is_i2p_name};
    use std::io::ErrorKind;

    #[test]
    fn only_i2p_names_pass_the_name_rule() {
        assert!(is_i2p_name("example.i2p"));
        assert!(is_i2p_name("Example.I2P."));
        assert!(is_i2p_name("abcdefg.b32.i2p"));
        assert!(!is_i2p_name(".i2p"));
        assert!(!is_i2p_name("example.com"));
        assert!(!is_i2p_name("example.onion"));
        assert!(!is_i2p_name("i2p.example.com"));
        assert!(!is_i2p_name("notani2p"));
    }

    #[tokio::test]
    async fn i2p_exit_refuses_clearnet_names_before_connecting() {
        let dead = "127.0.0.1:1".parse().unwrap();
        let e = Exit::I2p(dead)
            .connect("example.com", 80)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PermissionDenied);
    }
}
