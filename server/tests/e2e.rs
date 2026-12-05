use std::{
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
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
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};
use vegvisir_proto::{encode_v2, profile::Profile, session::STATUS_FAILED, session::STATUS_OK};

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

fn admin(dir: &Path, args: &[&str]) {
    let st = Command::new(env!("CARGO_BIN_EXE_vegvisir-server"))
        .arg("--dir")
        .arg(dir)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "admin command failed: {args:?}");
}

struct Harness {
    child: Child,
    port: u16,
    dir: PathBuf,
    alice: Profile,
    bob: Profile,
    log: Log,
}

impl Harness {
    async fn start() -> Self {
        Self::start_with("tor").await
    }

    async fn start_with(exit: &str) -> Self {
        for _ in 0..5 {
            if let Some(h) = Self::try_start(exit).await {
                return h;
            }
        }
        panic!("server did not start after 5 attempts");
    }

    async fn try_start(exit: &str) -> Option<Self> {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let dir = std::env::temp_dir().join(format!("vegvisir-e2e-{port}"));
        let _ = std::fs::remove_dir_all(&dir);

        admin(
            &dir,
            &["init", "--host", "localhost", "--port", &port.to_string()],
        );
        let mut profiles = Vec::new();
        for name in ["alice", "bob"] {
            let out = dir.join(format!("{name}.vegvisir"));
            admin(&dir, &["add-client", name, "--out", out.to_str().unwrap()]);
            profiles.push(Profile::parse(&std::fs::read_to_string(&out).unwrap()).unwrap());
        }
        let bob = profiles.pop().unwrap();
        let alice = profiles.pop().unwrap();

        let log: Log = Arc::default();
        let target = echo_server().await;
        let tor = mock_tor(target, log.clone()).await;
        let decoy = decoy_server().await;

        let child = Command::new(env!("CARGO_BIN_EXE_vegvisir-server"))
            .arg("--dir")
            .arg(&dir)
            .args(["run", "--listen"])
            .arg(format!("127.0.0.1:{port}"))
            .args(["--exit", exit])
            .arg("--tor")
            .arg(tor.to_string())
            .arg("--i2p")
            .arg(tor.to_string())
            .arg("--decoy")
            .arg(decoy.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn server");

        let mut h = Harness {
            child,
            port,
            dir,
            alice,
            bob,
            log,
        };
        for _ in 0..100 {
            if matches!(h.child.try_wait(), Ok(Some(_))) {
                return None;
            }
            if h.try_tls().await {
                return Some(h);
            }
            sleep(Duration::from_millis(100)).await;
        }
        None
    }

    async fn try_tls(&self) -> bool {
        let mut roots = RootCertStore::empty();
        let der = match rustls_pemfile::certs(&mut self.alice.cert_pem.as_bytes()).next() {
            Some(Ok(d)) => d,
            _ => return false,
        };
        if roots.add(der).is_err() {
            return false;
        }
        let cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = match timeout(
            Duration::from_secs(1),
            TcpStream::connect(("127.0.0.1", self.port)),
        )
        .await
        {
            Ok(Ok(t)) => t,
            _ => return false,
        };
        let name = ServerName::try_from("localhost").unwrap();
        matches!(
            timeout(
                Duration::from_secs(2),
                TlsConnector::from(Arc::new(cfg)).connect(name, tcp)
            )
            .await,
            Ok(Ok(_))
        )
    }

    async fn connect(&self) -> TlsStream<TcpStream> {
        let mut roots = RootCertStore::empty();
        let der = rustls_pemfile::certs(&mut self.alice.cert_pem.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        roots.add(der).unwrap();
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

fn req(p: &Profile, host: &str, port: u16) -> Vec<u8> {
    encode_v2(&p.id, &p.secret, host, port).unwrap()
}

async fn read_all(c: &mut TlsStream<TcpStream>) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out).await;
    out
}

async fn open_and_echo(h: &Harness, p: &Profile, host: &str) {
    let mut c = h.connect().await;
    c.write_all(&req(p, host, 4242)).await.unwrap();
    let mut st = [0u8; 1];
    c.read_exact(&mut st).await.unwrap();
    assert_eq!(st[0], STATUS_OK);
    c.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");
}

#[tokio::test]
async fn data_flows_and_domain_is_not_resolved_locally() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;
        open_and_echo(&h, &h.alice, "does-not-exist.invalid").await;
        assert_eq!(
            h.tor_log(),
            vec![("does-not-exist.invalid".to_string(), 4242)]
        );
    })
    .await
    .expect("timed out");
}

#[tokio::test]
async fn failed_destination_returns_failure_status() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;
        let mut c = h.connect().await;
        c.write_all(&req(&h.alice, "refuse.invalid", 80))
            .await
            .unwrap();
        let mut st = [0u8; 1];
        c.read_exact(&mut st).await.unwrap();
        assert_eq!(st[0], STATUS_FAILED);
    })
    .await
    .expect("timed out");
}

#[tokio::test]
async fn private_destination_is_denied_without_touching_tor() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;
        let mut c = h.connect().await;
        c.write_all(&req(&h.alice, "127.0.0.1", 22)).await.unwrap();
        let mut st = [0u8; 1];
        c.read_exact(&mut st).await.unwrap();
        assert_eq!(st[0], 2);
        assert!(h.tor_log().is_empty());
    })
    .await
    .expect("timed out");
}

#[tokio::test]
async fn wrong_secret_and_unknown_id_get_decoy() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;
        let mut c = h.connect().await;
        let bad = encode_v2(&h.alice.id, &[7u8; 32], "example.com", 443).unwrap();
        c.write_all(&bad).await.unwrap();
        assert_eq!(read_all(&mut c).await, b"DECOY");

        let mut c = h.connect().await;
        let unknown = encode_v2(&[1u8; 8], &h.alice.secret, "example.com", 443).unwrap();
        c.write_all(&unknown).await.unwrap();
        assert_eq!(read_all(&mut c).await, b"DECOY");
        assert!(h.tor_log().is_empty());
    })
    .await
    .expect("timed out");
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
    .expect("timed out");
}

#[tokio::test]
async fn replayed_request_gets_decoy() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;
        let r = req(&h.alice, "does-not-exist.invalid", 4242);
        let mut first = h.connect().await;
        first.write_all(&r).await.unwrap();
        let mut st = [0u8; 1];
        first.read_exact(&mut st).await.unwrap();
        assert_eq!(st[0], STATUS_OK);

        let mut second = h.connect().await;
        second.write_all(&r).await.unwrap();
        assert_eq!(read_all(&mut second).await, b"DECOY");
        assert_eq!(h.tor_log().len(), 1);
    })
    .await
    .expect("timed out");
}

#[tokio::test]
async fn revoking_one_client_is_live_and_keeps_the_other() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;
        open_and_echo(&h, &h.alice, "a.invalid").await;
        open_and_echo(&h, &h.bob, "b.invalid").await;

        admin(&h.dir, &["revoke", "alice"]);

        let mut c = h.connect().await;
        c.write_all(&req(&h.alice, "a.invalid", 4242))
            .await
            .unwrap();
        assert_eq!(read_all(&mut c).await, b"DECOY");
        open_and_echo(&h, &h.bob, "b2.invalid").await;
    })
    .await
    .expect("timed out");
}

#[tokio::test]
async fn direct_exit_denies_private_literal_addresses() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start_with("direct").await;
        let mut c = h.connect().await;
        c.write_all(&req(&h.alice, "127.0.0.1", 22)).await.unwrap();
        let mut st = [0u8; 1];
        c.read_exact(&mut st).await.unwrap();
        assert_eq!(st[0], 2);
        assert!(h.tor_log().is_empty());
    })
    .await
    .expect("timed out");
}

#[tokio::test]
async fn direct_exit_denies_localhost_names() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start_with("direct").await;
        let mut c = h.connect().await;
        c.write_all(&req(&h.alice, "localhost", 22)).await.unwrap();
        let mut st = [0u8; 1];
        c.read_exact(&mut st).await.unwrap();
        assert_eq!(st[0], 2);
    })
    .await
    .expect("timed out");
}

#[tokio::test]
async fn direct_exit_failure_never_touches_tor() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start_with("direct").await;
        let mut c = h.connect().await;
        c.write_all(&req(&h.alice, "refuse.invalid", 80))
            .await
            .unwrap();
        let mut st = [0u8; 1];
        c.read_exact(&mut st).await.unwrap();
        assert_eq!(st[0], STATUS_FAILED);
        assert!(h.tor_log().is_empty());
    })
    .await
    .expect("timed out");
}

#[tokio::test]
async fn i2p_exit_forwards_only_i2p_names() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start_with("i2p").await;
        open_and_echo(&h, &h.alice, "example.i2p").await;
        assert_eq!(h.tor_log(), vec![("example.i2p".to_string(), 4242)]);
    })
    .await
    .expect("timed out");
}

#[tokio::test]
async fn i2p_exit_refuses_clearnet_names() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start_with("i2p").await;
        let mut c = h.connect().await;
        c.write_all(&req(&h.alice, "example.com", 80))
            .await
            .unwrap();
        let mut st = [0u8; 1];
        c.read_exact(&mut st).await.unwrap();
        assert_eq!(st[0], 2);
        assert!(h.tor_log().is_empty());
    })
    .await
    .expect("timed out");
}
