use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        ClientConfig, RootCertStore,
        pki_types::{CertificateDer, ServerName},
    },
};
use vegvisir_proto::{
    encode,
    session::{STATUS_FAILED, STATUS_OK},
};

const SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const WRONG: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

type Log = Arc<Mutex<Vec<(String, u16)>>>;

async fn echo_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.into_split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

async fn decoy_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"DECOY").await;
                let _ = s.shutdown().await;
                while matches!(s.read(&mut b).await, Ok(n) if n > 0) {}
            });
        }
    });
    addr
}

/// Fake Tor: records every requested (host, port) and relays to `target`.
async fn mock_tor(target: SocketAddr, log: Log) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let log = log.clone();
            tokio::spawn(async move {
                let mut h = [0u8; 2];
                s.read_exact(&mut h).await.unwrap();
                let mut m = vec![0u8; h[1] as usize];
                s.read_exact(&mut m).await.unwrap();
                s.write_all(&[5, 0]).await.unwrap();
                let mut r = [0u8; 4];
                s.read_exact(&mut r).await.unwrap();
                let host = match r[3] {
                    3 => {
                        let n = s.read_u8().await.unwrap() as usize;
                        let mut b = vec![0u8; n];
                        s.read_exact(&mut b).await.unwrap();
                        String::from_utf8(b).unwrap()
                    }
                    1 => {
                        let mut b = [0u8; 4];
                        s.read_exact(&mut b).await.unwrap();
                        Ipv4Addr::from(b).to_string()
                    }
                    other => panic!("unexpected atyp {other}"),
                };
                let port = s.read_u16().await.unwrap();
                log.lock().unwrap().push((host.clone(), port));
                if host.starts_with("refuse") {
                    s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                    return;
                }
                let mut up = TcpStream::connect(target).await.unwrap();
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                let _ = copy_bidirectional(&mut s, &mut up).await;
            });
        }
    });
    addr
}

struct Harness {
    child: Child,
    port: u16,
    dir: PathBuf,
    cert_der: CertificateDer<'static>,
    log: Log,
}

impl Harness {
    async fn start() -> Self {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let dir = std::env::temp_dir().join(format!("vegvisir-e2e-{port}"));
        std::fs::create_dir_all(&dir).unwrap();

        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(dir.join("cert.pem"), ck.cert.pem()).unwrap();
        std::fs::write(dir.join("key.pem"), ck.key_pair.serialize_pem()).unwrap();
        std::fs::write(dir.join("secret.key"), SECRET).unwrap();
        let cert_der = ck.cert.der().clone();

        let log: Log = Arc::default();
        let target = echo_server().await;
        let tor = mock_tor(target, log.clone()).await;
        let decoy = decoy_server().await;

        let child = Command::new(env!("CARGO_BIN_EXE_vegvisir-server"))
            .env("VEGVISIR_LISTEN", format!("127.0.0.1:{port}"))
            .env("VEGVISIR_CERT", dir.join("cert.pem"))
            .env("VEGVISIR_KEY", dir.join("key.pem"))
            .env("VEGVISIR_SECRET_FILE", dir.join("secret.key"))
            .env("VEGVISIR_TOR", tor.to_string())
            .env("VEGVISIR_DECOY", decoy.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn server");

        let h = Harness {
            child,
            port,
            dir,
            cert_der,
            log,
        };
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return h;
            }
            sleep(Duration::from_millis(100)).await;
        }
        panic!("server did not start");
    }

    async fn connect(&self) -> TlsStream<TcpStream> {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert_der.clone()).unwrap();
        let cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap()
    }

    fn tor_log(&self) -> Vec<(String, u16)> {
        self.log.lock().unwrap().clone()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn read_all(c: &mut TlsStream<TcpStream>) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out).await;
    out
}

#[tokio::test]
async fn data_flows_and_domain_is_not_resolved_locally() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;
        let mut c = h.connect().await;
        let req = encode(SECRET.as_bytes(), "does-not-exist.invalid", 4242).unwrap();
        c.write_all(&req).await.unwrap();
        let mut st = [0u8; 1];
        c.read_exact(&mut st).await.unwrap();
        assert_eq!(st[0], STATUS_OK);
        c.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        assert_eq!(
            h.tor_log(),
            vec![("does-not-exist.invalid".to_string(), 4242)]
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn failed_destination_returns_failure_status() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;
        let mut c = h.connect().await;
        let req = encode(SECRET.as_bytes(), "refuse.invalid", 80).unwrap();
        c.write_all(&req).await.unwrap();
        let mut st = [0u8; 1];
        c.read_exact(&mut st).await.unwrap();
        assert_eq!(st[0], STATUS_FAILED);
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn wrong_key_gets_decoy_and_never_reaches_tor() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;
        let mut c = h.connect().await;
        let req = encode(WRONG.as_bytes(), "example.com", 443).unwrap();
        c.write_all(&req).await.unwrap();
        assert_eq!(read_all(&mut c).await, b"DECOY");
        assert!(h.tor_log().is_empty());
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn http_probe_gets_decoy() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;
        let mut c = h.connect().await;
        c.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(read_all(&mut c).await, b"DECOY");
        assert!(h.tor_log().is_empty());
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn replayed_request_gets_decoy() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;
        let req = encode(SECRET.as_bytes(), "does-not-exist.invalid", 4242).unwrap();

        let mut first = h.connect().await;
        first.write_all(&req).await.unwrap();
        let mut st = [0u8; 1];
        first.read_exact(&mut st).await.unwrap();
        assert_eq!(st[0], STATUS_OK);

        let mut second = h.connect().await;
        second.write_all(&req).await.unwrap();
        assert_eq!(read_all(&mut second).await, b"DECOY");
        assert_eq!(h.tor_log().len(), 1);
    })
    .await
    .expect("test timed out");
}
