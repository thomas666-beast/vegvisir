use std::{
    fs::File,
    io,
    io::BufReader,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskCx, Poll},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use tokio::{
    io::{AsyncRead, AsyncWriteExt, ReadBuf, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::{sleep, timeout},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, pki_types::CertificateDer},
    server::TlsStream,
};
use tokio_socks::tcp::Socks5Stream;
use tracing::{debug, info, warn};
use vegvisir_proto::{
    Replay, decode,
    session::{STATUS_FAILED, STATUS_OK, STATUS_TIMEOUT, relay},
};

const STEP_TIMEOUT: Duration = Duration::from_secs(10);
const TOR_TIMEOUT: Duration = Duration::from_secs(60);
const DECOY_MAX_LIFETIME: Duration = Duration::from_secs(120);
const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_CONNS: usize = 512;

struct Shared {
    acceptor: TlsAcceptor,
    secret: Vec<u8>,
    replay: Replay,
    tor: String,
    decoy: String,
}

struct Tap<'a, R> {
    inner: &'a mut R,
    buf: Vec<u8>,
}

impl<'a, R> Tap<'a, R> {
    fn new(inner: &'a mut R) -> Self {
        Self {
            inner,
            buf: Vec::new(),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Tap<'_, R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskCx<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        let start = out.filled().len();
        match Pin::new(&mut *me.inner).poll_read(cx, out) {
            Poll::Ready(Ok(())) => {
                me.buf.extend_from_slice(&out.filled()[start..]);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn load_tls(cert: &str, key: &str) -> Result<TlsAcceptor> {
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(File::open(cert).context("open cert")?))
            .collect::<Result<_, _>>()?;
    let key =
        rustls_pemfile::private_key(&mut BufReader::new(File::open(key).context("open key")?))?
            .ok_or_else(|| anyhow!("no private key in file"))?;
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

async fn fallback(mut tls: TlsStream<TcpStream>, seen: Vec<u8>, decoy: &str) -> Result<()> {
    let mut d = timeout(STEP_TIMEOUT, TcpStream::connect(decoy))
        .await
        .context("decoy connect timeout")??;
    d.write_all(&seen).await?;
    timeout(DECOY_MAX_LIFETIME, copy_bidirectional(&mut tls, &mut d))
        .await
        .context("decoy session too long")??;
    Ok(())
}

async fn handle(tcp: TcpStream, sh: Arc<Shared>) -> Result<()> {
    tcp.set_nodelay(true)?;
    let mut tls = timeout(STEP_TIMEOUT, sh.acceptor.accept(tcp))
        .await
        .context("tls handshake timeout")??;

    let mut tap = Tap::new(&mut tls);
    let parsed = timeout(STEP_TIMEOUT, decode(&mut tap, &sh.secret, &sh.replay)).await;
    let seen = std::mem::take(&mut tap.buf);

    let (host, port) = match parsed {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            debug!("rejected: {e:#}");
            return fallback(tls, seen, &sh.decoy).await;
        }
        Err(_) => {
            debug!("request timeout");
            return fallback(tls, seen, &sh.decoy).await;
        }
    };

    let connected = timeout(
        TOR_TIMEOUT,
        Socks5Stream::connect(sh.tor.as_str(), (host.as_str(), port)),
    )
    .await;
    let tor = match connected {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let _ = tls.write_all(&[STATUS_FAILED]).await;
            let _ = tls.flush().await;
            return Err(e.into());
        }
        Err(_) => {
            let _ = tls.write_all(&[STATUS_TIMEOUT]).await;
            let _ = tls.flush().await;
            bail!("tor connect timeout");
        }
    };
    tls.write_all(&[STATUS_OK]).await?;
    tls.flush().await?;
    relay(tls, tor, IDLE_TIMEOUT).await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let listen = env_or("VEGVISIR_LISTEN", "127.0.0.1:8443");
    let cert = env_or("VEGVISIR_CERT", "certs/cert.pem");
    let key = env_or("VEGVISIR_KEY", "certs/key.pem");
    let secret_path = env_or("VEGVISIR_SECRET_FILE", "secret.key");
    let tor = env_or("VEGVISIR_TOR", "127.0.0.1:9050");
    let decoy = env_or("VEGVISIR_DECOY", "127.0.0.1:8080");

    let secret = std::fs::read_to_string(&secret_path)
        .with_context(|| format!("read {secret_path}"))?
        .trim()
        .as_bytes()
        .to_vec();
    if secret.len() < 32 {
        bail!("secret must be at least 32 characters");
    }

    let shared = Arc::new(Shared {
        acceptor: load_tls(&cert, &key)?,
        secret,
        replay: Replay::new(),
        tor,
        decoy,
    });
    let limit = Arc::new(Semaphore::new(MAX_CONNS));
    let listener = TcpListener::bind(&listen).await?;
    info!("vegvisir-server listening on {listen}");

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => { info!("shutting down"); return Ok(()); }
            res = listener.accept() => {
                let (sock, peer) = match res {
                    Ok(v) => v,
                    Err(e) => { warn!("accept failed: {e}"); sleep(Duration::from_millis(100)).await; continue; }
                };
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    debug!("connection limit reached");
                    continue;
                };
                let sh = shared.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = handle(sock, sh).await {
                        debug!("{peer}: {e:#}");
                    }
                });
            }
        }
    }
}
