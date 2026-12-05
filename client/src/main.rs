mod dns;
mod sys;
mod tun;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::{
    fs,
    io::Write,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::{sleep, timeout},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName, version::TLS13},
};
use tracing::{debug, info, warn};
use vegvisir_proto::{
    encode_v2,
    keys::to_hex,
    profile::{Bridge, Profile},
    session::{STATUS_FAILED, STATUS_OK, STATUS_TIMEOUT, relay},
};

const STEP: Duration = Duration::from_secs(10);
const CONNECT: Duration = Duration::from_secs(70);
const IDLE: Duration = Duration::from_secs(600);
const STATUS_DENIED: u8 = 2;
const MAX_CONNS: usize = 256;

#[derive(Parser)]
#[command(name = "vegvisir-client", version, about = "Vegvisir client")]
struct Cli {
    /// Profile file (default: ~/.config/vegvisir/profile.vegvisir)
    #[arg(long, global = true)]
    profile: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Install a profile file received from the server admin
    Import {
        file: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Show which server the profile points to
    Info,
    /// Put a bridge in front of the server: the argument is a plain profile issued by the bridge's admin
    AttachBridge { file: PathBuf },
    /// Check that the whole chain works (client -> server -> Tor -> internet)
    Test,
    /// Run the local SOCKS5 proxy
    Connect {
        #[arg(long, default_value = "127.0.0.1:1080")]
        listen: SocketAddr,
    },
    /// Experimental: carry TCP flows from a TUN device through the tunnel
    Tun {
        #[arg(long, default_value = "vv0")]
        name: String,
        #[arg(long, default_value = "198.18.0.1")]
        address: Ipv4Addr,
    },
    /// Send ALL traffic through the tunnel (needs sudo; sets routes, DNS, kill switch)
    Up {
        #[arg(long, default_value = "vv0")]
        name: String,
        #[arg(long, default_value = "198.18.0.1")]
        address: Ipv4Addr,
        /// Address that must stay outside the tunnel (e.g. a Tor bridge). Repeatable.
        #[arg(long)]
        bypass: Vec<Ipv4Addr>,
        /// Also allow traffic to private LAN ranges
        #[arg(long)]
        allow_lan: bool,
    },
    /// Remove routes, DNS changes and the kill switch left by `up`
    Down,
}

fn sudo_user_home() -> Option<PathBuf> {
    let user = std::env::var("SUDO_USER").ok()?;
    let pw = fs::read_to_string("/etc/passwd").ok()?;
    pw.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() > 5 && f[0] == user).then(|| PathBuf::from(f[5]))
    })
}

fn default_profile_path() -> Result<PathBuf> {
    if let Some(home) = sudo_user_home() {
        return Ok(home.join(".config/vegvisir/profile.vegvisir"));
    }
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from(std::env::var_os("HOME").context("HOME not set; use --profile")?)
            .join(".config"),
    };
    Ok(base.join("vegvisir").join("profile.vegvisir"))
}

fn profile_path(opt: &Option<PathBuf>) -> Result<PathBuf> {
    match opt {
        Some(p) => Ok(p.clone()),
        None => default_profile_path(),
    }
}

fn load_profile(path: &Path) -> Result<Profile> {
    let text = fs::read_to_string(path).with_context(|| {
        format!(
            "cannot read profile {} (run `import` first?)",
            path.display()
        )
    })?;
    Profile::parse(&text)
}

fn import(file: &Path, dest: &Path, force: bool) -> Result<()> {
    let text =
        fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    let p = Profile::parse(&text)?;
    if dest.exists() && !force {
        bail!("{} exists; use --force to replace it", dest.display());
    }
    if let Some(dir) = dest.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(dest)?.write_all(p.render().as_bytes())?;
    println!("profile for {} installed at {}", p.server, dest.display());
    Ok(())
}

const BRIDGE_HOST: &str = "relay.invalid";
const BRIDGE_PORT: u16 = 443;

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
type Tunnel = Box<dyn Stream>;

fn write_profile(p: &Profile, dest: &Path) -> Result<()> {
    let tmp = dest.with_extension("tmp");
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(&tmp)?.write_all(p.render().as_bytes())?;
    fs::rename(&tmp, dest)?;
    Ok(())
}

fn attach_bridge(bridge_file: &Path, dest: &Path) -> Result<()> {
    let text = fs::read_to_string(bridge_file)
        .with_context(|| format!("cannot read {}", bridge_file.display()))?;
    let b = Profile::parse(&text)?;
    if b.bridge.is_some() {
        bail!("that file is itself a bridged profile; use the plain profile issued by the bridge");
    }
    let mut p = load_profile(dest)?;
    p.bridge = Some(Bridge {
        server: b.server,
        sni: b.sni,
        id: b.id,
        secret: b.secret,
        cert_pem: b.cert_pem,
    });
    write_profile(&p, dest)?;
    let hop = p.first_hop().to_string();
    println!("bridge attached: client -> {hop} -> {}", p.server);
    Ok(())
}

fn connector_for(cert_pem: &str, sni: &str) -> Result<(TlsConnector, ServerName<'static>)> {
    let mut roots = RootCertStore::empty();
    let mut n = 0;
    for c in rustls_pemfile::certs(&mut cert_pem.as_bytes()) {
        roots.add(c?)?;
        n += 1;
    }
    if n == 0 {
        bail!("profile contains no certificate");
    }
    let cfg = ClientConfig::builder_with_protocol_versions(&[&TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(sni.to_string()).context("bad sni in profile")?;
    Ok((TlsConnector::from(Arc::new(cfg)), name))
}

struct Ctx {
    profile: Profile,
    connector: TlsConnector,
    name: ServerName<'static>,
    bridge: Option<(TlsConnector, ServerName<'static>)>,
}

impl Ctx {
    fn new(profile: Profile) -> Result<Self> {
        let (connector, name) = connector_for(&profile.cert_pem, &profile.sni)?;
        let bridge = profile
            .bridge
            .as_ref()
            .map(|b| connector_for(&b.cert_pem, &b.sni).context("bad bridge entry in profile"))
            .transpose()?;
        Ok(Self {
            profile,
            connector,
            name,
            bridge,
        })
    }

    /// Opens a tunnel; returns the stream and the exit server's status byte.
    /// With a bridge: TLS to the bridge first, then TLS to the exit inside it.
    async fn open(&self, host: &str, port: u16) -> Result<(Tunnel, u8)> {
        let tcp = timeout(STEP, TcpStream::connect(self.profile.first_hop()))
            .await
            .context("timed out connecting to server")?
            .context("cannot connect to server")?;
        let _ = tcp.set_nodelay(true);
        let mut link: Tunnel = Box::new(tcp);
        if let (Some(b), Some((conn, bname))) = (&self.profile.bridge, &self.bridge) {
            let mut outer = timeout(STEP, conn.connect(bname.clone(), link))
                .await
                .context("TLS handshake with the bridge timed out")?
                .context(
                    "TLS handshake with the bridge failed (wrong bridge certificate in profile?)",
                )?;
            let req = encode_v2(&b.id, &b.secret, BRIDGE_HOST, BRIDGE_PORT)?;
            outer.write_all(&req).await?;
            let mut st = [0u8; 1];
            timeout(STEP, outer.read_exact(&mut st))
                .await
                .context("bridge did not answer")?
                .context("bridge closed the connection")?;
            if st[0] != STATUS_OK {
                bail!(
                    "bridge did not forward the connection (status {}; check the bridge credentials and that the bridge can reach the exit)",
                    st[0]
                );
            }
            link = Box::new(outer);
        }
        let mut tls = timeout(STEP, self.connector.connect(self.name.clone(), link))
            .await
            .context("TLS handshake timed out")?
            .context("TLS handshake failed (wrong certificate in profile?)")?;
        let req = encode_v2(&self.profile.id, &self.profile.secret, host, port)?;
        tls.write_all(&req).await?;
        let mut st = [0u8; 1];
        tls.read_exact(&mut st)
            .await
            .context("server closed the connection")?;
        Ok((Box::new(tls), st[0]))
    }
}

/// Human-readable path a connection takes: `server`, or `bridge -> exit`.
fn route(p: &Profile) -> String {
    match &p.bridge {
        Some(b) => format!("bridge {} -> exit {}", b.server, p.server),
        None => p.server.clone(),
    }
}

fn known_status(st: u8) -> bool {
    matches!(
        st,
        STATUS_OK | STATUS_FAILED | STATUS_DENIED | STATUS_TIMEOUT
    )
}

fn socks_code(st: u8) -> u8 {
    match st {
        STATUS_OK => 0,
        STATUS_DENIED => 2,
        STATUS_TIMEOUT => 6,
        _ => 1,
    }
}

async fn socks_reply(s: &mut TcpStream, code: u8) -> std::io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

async fn socks_handshake(s: &mut TcpStream) -> Result<(String, u16)> {
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await?;
    if h[0] != 5 {
        bail!("not SOCKS5");
    }
    let mut methods = vec![0u8; h[1] as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        s.write_all(&[5, 0xff]).await?;
        bail!("no acceptable auth method");
    }
    s.write_all(&[5, 0]).await?;

    let mut r = [0u8; 4];
    s.read_exact(&mut r).await?;
    if r[0] != 5 {
        bail!("bad request version");
    }
    if r[1] != 1 {
        let _ = socks_reply(s, 7).await;
        bail!("only CONNECT is supported");
    }
    let host = match r[3] {
        1 => {
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        3 => {
            let n = s.read_u8().await? as usize;
            if n == 0 {
                bail!("empty host");
            }
            let mut b = vec![0u8; n];
            s.read_exact(&mut b).await?;
            String::from_utf8(b).context("host not utf8")?
        }
        4 => {
            let mut b = [0u8; 16];
            s.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        _ => {
            let _ = socks_reply(s, 8).await;
            bail!("unsupported address type");
        }
    };
    let port = s.read_u16().await?;
    Ok((host, port))
}

async fn handle(mut s: TcpStream, ctx: Arc<Ctx>) -> Result<()> {
    let _ = s.set_nodelay(true);
    let (host, port) = match timeout(STEP, socks_handshake(&mut s)).await {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => {
            debug!("bad SOCKS request: {e}");
            return Ok(());
        }
        Err(_) => {
            debug!("SOCKS handshake timed out");
            return Ok(());
        }
    };
    debug!("request for {host}:{port}");
    let (tls, st) = match timeout(CONNECT, ctx.open(&host, port)).await {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            let _ = socks_reply(&mut s, 1).await;
            return Err(e);
        }
        Err(_) => {
            let _ = socks_reply(&mut s, 6).await;
            bail!("timed out opening tunnel");
        }
    };
    if st != STATUS_OK {
        let _ = socks_reply(&mut s, socks_code(st)).await;
        if !known_status(st) {
            bail!(
                "server did not accept this client (revoked, wrong profile, or clock off by over 60s)"
            );
        }
        debug!("server refused {host}:{port} with status {st}");
        return Ok(());
    }
    socks_reply(&mut s, 0).await?;
    let r = relay(s, tls, IDLE).await;
    debug!("closed {host}:{port}: {r:?}");
    Ok(())
}

async fn connect(ctx: Arc<Ctx>, listen: SocketAddr) -> Result<()> {
    if !listen.ip().is_loopback() {
        warn!("listening on a non-loopback address exposes this proxy to your network");
    }
    let listener = TcpListener::bind(listen).await?;
    info!(
        "SOCKS5 proxy on {listen}, route {}, key id {}",
        route(&ctx.profile),
        to_hex(&ctx.profile.id)
    );
    let limit = Arc::new(Semaphore::new(MAX_CONNS));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("shutting down");
                return Ok(());
            }
            acc = listener.accept() => {
                let (s, _) = match acc {
                    Ok(x) => x,
                    Err(e) => {
                        warn!("accept failed: {e}");
                        sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle(s, ctx).await {
                        warn!("{e:#}");
                    }
                    drop(permit);
                });
            }
        }
    }
}

async fn test(ctx: &Ctx) -> Result<()> {
    println!("connecting to {} ...", route(&ctx.profile));
    let (mut tls, st) = timeout(CONNECT, ctx.open("example.com", 80))
        .await
        .context("timed out (Tor can be slow; try again)")??;
    if st != STATUS_OK {
        if known_status(st) {
            bail!("server replied with status {st}");
        }
        bail!("server did not accept this client (revoked, wrong profile, or clock skew)");
    }
    tls.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await?;
    let mut out = Vec::new();
    let _ = timeout(Duration::from_secs(90), tls.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out);
    let first = text.lines().next().unwrap_or("(empty response)");
    println!("tunnel works: {first} ({} bytes received)", out.len());
    if !first.starts_with("HTTP/") {
        bail!("unexpected response through the tunnel");
    }
    Ok(())
}

async fn up(
    ctx: Arc<Ctx>,
    name: &str,
    address: Ipv4Addr,
    bypass: Vec<Ipv4Addr>,
    allow_lan: bool,
) -> Result<()> {
    if !sys::is_root() {
        bail!("`up` changes routes, DNS and firewall rules; run it with sudo");
    }
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("bad device name");
    }
    let server: SocketAddr = ctx
        .profile
        .first_hop()
        .parse()
        .context("the profile's first hop (the bridge if set, else the server) must be IP:port for now (use `init --host <IPv4>`)")?;
    let SocketAddr::V4(server) = server else {
        bail!("IPv6 servers are not supported yet");
    };
    sys::cleanup_stale();
    let phys = sys::route_for(Ipv4Addr::new(1, 1, 1, 1))
        .context("no default route; are you online?")?
        .1;
    let mut sess = sys::Session::new(name);
    for ip in std::iter::once(*server.ip()).chain(bypass.iter().copied()) {
        if !ip.is_loopback() {
            sess.add_bypass(ip)?;
        }
    }
    let rules = sys::ruleset(name, *server.ip(), server.port(), &bypass, allow_lan);
    tun::run(ctx, name, address, || {
        sess.killswitch(&rules)?;
        sess.route_all()?;
        sess.dns(address, &phys)?;
        info!("all traffic now goes through the tunnel; Ctrl+C restores normal networking");
        Ok(())
    })
    .await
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
    let path = profile_path(&cli.profile)?;
    match cli.cmd {
        Cmd::Import { file, force } => import(&file, &path, force),
        Cmd::AttachBridge { file } => attach_bridge(&file, &path),
        Cmd::Info => {
            let p = load_profile(&path)?;
            let mut text = format!(
                "profile : {}\nserver  : {}\nsni     : {}\nkey id  : {}\n",
                path.display(),
                p.server,
                p.sni,
                to_hex(&p.id)
            );
            if let Some(b) = &p.bridge {
                text.push_str(&format!(
                    "bridge  : {} (first hop; the server above is reached through it)\n",
                    b.server
                ));
            }
            let _ = std::io::stdout().write_all(text.as_bytes());
            Ok(())
        }
        Cmd::Test => test(&Ctx::new(load_profile(&path)?)?).await,
        Cmd::Connect { listen } => connect(Arc::new(Ctx::new(load_profile(&path)?)?), listen).await,
        Cmd::Tun { name, address } => {
            tun::run(
                Arc::new(Ctx::new(load_profile(&path)?)?),
                &name,
                address,
                || Ok(()),
            )
            .await
        }
        Cmd::Up {
            name,
            address,
            bypass,
            allow_lan,
        } => {
            up(
                Arc::new(Ctx::new(load_profile(&path)?)?),
                &name,
                address,
                bypass,
                allow_lan,
            )
            .await
        }
        Cmd::Down => sys::down(),
    }
}
