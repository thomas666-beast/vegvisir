use std::{
    fs::File,
    io::BufReader,
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};
use tracing::{debug, info, warn};
use vegvisir_proto::session::{STATUS_OK, relay};

const STEP_TIMEOUT: Duration = Duration::from_secs(15);
const STATUS_WAIT: Duration = Duration::from_secs(90);
const IDLE_TIMEOUT: Duration = Duration::from_secs(600);

struct Shared {
    connector: TlsConnector,
    server: String,
    name: ServerName<'static>,
    secret: Vec<u8>,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

async fn reply<W: AsyncWriteExt + Unpin>(w: &mut W, code: u8) -> Result<()> {
    w.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    Ok(())
}

async fn socks_handshake(s: &mut TcpStream) -> Result<(String, u16)> {
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await?;
    if h[0] != 5 {
        bail!("not socks5");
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
        reply(s, 7).await?;
        bail!("only CONNECT supported");
    }
    let host = match r[3] {
        1 => {
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        3 => {
            let n = s.read_u8().await? as usize;
            let mut b = vec![0u8; n];
            s.read_exact(&mut b).await?;
            String::from_utf8(b).context("domain not utf8")?
        }
        4 => {
            let mut b = [0u8; 16];
            s.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        _ => {
            reply(s, 8).await?;
            bail!("unsupported address type");
        }
    };
    let port = s.read_u16().await?;
    Ok((host, port))
}

async fn connect_upstream(
    sh: &Shared,
    host: &str,
    port: u16,
) -> Result<(TlsStream<TcpStream>, u8)> {
    let tcp = timeout(STEP_TIMEOUT, TcpStream::connect(&sh.server))
        .await
        .context("server connect timeout")??;
    tcp.set_nodelay(true)?;
    let mut tls = timeout(STEP_TIMEOUT, sh.connector.connect(sh.name.clone(), tcp))
        .await
        .context("tls timeout")??;
    let req = vegvisir_proto::encode(&sh.secret, host, port)?;
    tls.write_all(&req).await?;
    tls.flush().await?;

    let mut status = [0u8; 1];
    timeout(STATUS_WAIT, tls.read_exact(&mut status))
        .await
        .context("status timeout")??;
    Ok((tls, status[0]))
}

async fn handle(mut client: TcpStream, sh: Arc<Shared>) -> Result<()> {
    client.set_nodelay(true)?;
    let (host, port) = timeout(STEP_TIMEOUT, socks_handshake(&mut client))
        .await
        .context("socks timeout")??;
    let (up, status) = match connect_upstream(&sh, &host, port).await {
        Ok(u) => u,
        Err(e) => {
            let _ = reply(&mut client, 5).await;
            return Err(e);
        }
    };
    if status != STATUS_OK {
        let _ = reply(&mut client, status).await;
        bail!("server returned status {status}");
    }
    reply(&mut client, 0).await?;
    relay(client, up, IDLE_TIMEOUT).await?;
    Ok(())
}

fn build_connector() -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    match std::env::var("VEGVISIR_CA") {
        Ok(path) => {
            for c in rustls_pemfile::certs(&mut BufReader::new(File::open(&path)?)) {
                roots.add(c?)?;
            }
        }
        Err(_) => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let listen = env_or("VEGVISIR_LISTEN", "127.0.0.1:1080");
    let server = env_or("VEGVISIR_SERVER", "127.0.0.1:8443");
    let sni = env_or("VEGVISIR_SNI", "localhost");
    let secret_path = env_or("VEGVISIR_SECRET_FILE", "secret.key");

    let secret = std::fs::read_to_string(&secret_path)
        .with_context(|| format!("read {secret_path}"))?
        .trim()
        .as_bytes()
        .to_vec();

    let shared = Arc::new(Shared {
        connector: build_connector()?,
        server,
        name: ServerName::try_from(sni).context("invalid SNI")?,
        secret,
    });

    let listener = TcpListener::bind(&listen).await?;
    info!("vegvisir-client SOCKS5 on {listen}");
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => { info!("shutting down"); return Ok(()); }
            res = listener.accept() => {
                let (sock, _) = match res {
                    Ok(v) => v,
                    Err(e) => { warn!("accept failed: {e}"); sleep(Duration::from_millis(100)).await; continue; }
                };
                let sh = shared.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle(sock, sh).await { debug!("{e:#}"); }
                });
            }
        }
    }
}
