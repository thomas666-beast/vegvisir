use std::{
    net::SocketAddr,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    },
};
use vegvisir_proto::{
    Replay, decode_v2,
    keys::{self, KeyStore},
    profile::Profile,
};

type Seen = Arc<Mutex<Vec<(String, u16)>>>;

async fn mock_server(store: Arc<KeyStore>, ck: &rcgen::CertifiedKey) -> (SocketAddr, Seen) {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let seen: Seen = Arc::default();
    let replay = Arc::new(Replay::new());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let (acc, store, replay, seen) = (
                acceptor.clone(),
                store.clone(),
                replay.clone(),
                seen2.clone(),
            );
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut raw = Vec::new();
                match decode_v2(&mut tls, &mut raw, &store, &replay).await {
                    Ok(req) => {
                        seen.lock().unwrap().push((req.host.clone(), req.port));
                        if req.host.starts_with("refuse") {
                            let _ = tls.write_all(&[1]).await;
                            let _ = tls.shutdown().await;
                            return;
                        }
                        let _ = tls.write_all(&[0]).await;
                        let (mut r, mut w) = tokio::io::split(tls);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    }
                    Err(_) => {
                        let _ = tls.write_all(b"DECOY").await;
                        let _ = tls.shutdown().await;
                    }
                }
            });
        }
    });
    (addr, seen)
}

struct Harness {
    child: Child,
    proxy: SocketAddr,
    db: PathBuf,
    dir: PathBuf,
    seen: Seen,
}

impl Harness {
    async fn start() -> Self {
        for _ in 0..5 {
            if let Some(h) = Self::try_start().await {
                return h;
            }
        }
        panic!("client did not start after 5 attempts");
    }

    async fn try_start() -> Option<Self> {
        let proxy_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let dir = std::env::temp_dir().join(format!("vegvisir-client-test-{proxy_port}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("clients.db");
        let key = keys::add_client(&db, "alice").unwrap();

        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let store = Arc::new(KeyStore::open(&db).unwrap());
        let (server, seen) = mock_server(store, &ck).await;

        let profile = Profile {
            bridge: None,
            server: format!("127.0.0.1:{}", server.port()),
            sni: "localhost".into(),
            id: key.id,
            secret: key.secret,
            cert_pem: ck.cert.pem(),
        };
        let pfile = dir.join("alice.vegvisir");
        std::fs::write(&pfile, profile.render()).unwrap();

        let proxy: SocketAddr = format!("127.0.0.1:{proxy_port}").parse().unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_vegvisir-client"))
            .arg("--profile")
            .arg(&pfile)
            .args(["connect", "--listen"])
            .arg(proxy.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn client");
        let mut h = Harness {
            child,
            proxy,
            db,
            dir,
            seen,
        };
        for _ in 0..100 {
            if matches!(h.child.try_wait(), Ok(Some(_))) {
                return None;
            }
            if h.probe().await {
                return Some(h);
            }
            sleep(Duration::from_millis(100)).await;
        }
        None
    }

    async fn probe(&self) -> bool {
        let work = async {
            let mut s = TcpStream::connect(self.proxy).await.ok()?;
            s.write_all(&[5, 1, 0]).await.ok()?;
            let mut m = [0u8; 2];
            s.read_exact(&mut m).await.ok()?;
            Some(m == [5, 0])
        };
        matches!(
            tokio::time::timeout(Duration::from_secs(2), work).await,
            Ok(Some(true))
        )
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn socks_connect(proxy: SocketAddr, host: &str, port: u16) -> (TcpStream, u8) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut m = [0u8; 2];
    s.read_exact(&mut m).await.unwrap();
    assert_eq!(m, [5, 0]);
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend(host.as_bytes());
    req.extend(port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    (s, rep[1])
}

#[tokio::test]
async fn domain_is_sent_unresolved_and_data_echoes() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;
        let (mut s, code) = socks_connect(h.proxy, "example.invalid", 4242).await;
        assert_eq!(code, 0);
        s.write_all(b"hello").await.unwrap();
        let mut b = [0u8; 5];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
        assert_eq!(
            *h.seen.lock().unwrap(),
            vec![("example.invalid".to_string(), 4242)]
        );
    })
    .await
    .expect("timed out");
}

#[tokio::test]
async fn refused_destination_maps_to_socks_failure() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;
        let (_s, code) = socks_connect(h.proxy, "refuse.invalid", 80).await;
        assert_eq!(code, 1);
    })
    .await
    .expect("timed out");
}

#[tokio::test]
async fn revoked_client_gets_socks_failure() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;
        keys::revoke(&h.db, "alice").unwrap();
        let (_s, code) = socks_connect(h.proxy, "example.invalid", 80).await;
        assert_eq!(code, 1);
        assert!(h.seen.lock().unwrap().is_empty());
    })
    .await
    .expect("timed out");
}

#[tokio::test]
async fn junk_and_unsupported_commands_do_not_break_the_proxy() {
    timeout(Duration::from_secs(30), async {
        let h = Harness::start().await;

        let mut j = TcpStream::connect(h.proxy).await.unwrap();
        j.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        drop(j);

        let mut u = TcpStream::connect(h.proxy).await.unwrap();
        u.write_all(&[5, 1, 0]).await.unwrap();
        let mut m = [0u8; 2];
        u.read_exact(&mut m).await.unwrap();
        u.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut rep = [0u8; 10];
        u.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 7);

        let (_s, code) = socks_connect(h.proxy, "example.invalid", 80).await;
        assert_eq!(code, 0);
    })
    .await
    .expect("timed out");
}
