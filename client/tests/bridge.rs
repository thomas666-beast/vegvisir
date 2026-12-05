// client/tests/bridge.rs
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
    profile::{Bridge, Profile},
};

type Seen = Arc<Mutex<Vec<(String, u16)>>>;

/// Mock Vegvisir server. With `forward`, it acts as a relay bridge: it answers
/// OK and then pipes raw bytes to `forward`. Without it, it echoes.
async fn mock(
    store: Arc<KeyStore>,
    ck: &rcgen::CertifiedKey,
    forward: Option<SocketAddr>,
) -> (SocketAddr, Seen) {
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
                        match forward {
                            Some(next) => {
                                let Ok(mut up) = TcpStream::connect(next).await else {
                                    let _ = tls.write_all(&[1]).await;
                                    return;
                                };
                                let _ = tls.write_all(&[0]).await;
                                let _ = tokio::io::copy_bidirectional(&mut tls, &mut up).await;
                            }
                            None => {
                                let _ = tls.write_all(&[0]).await;
                                let (mut r, mut w) = tokio::io::split(tls);
                                let _ = tokio::io::copy(&mut r, &mut w).await;
                            }
                        }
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
    dir: PathBuf,
    bridge_seen: Seen,
    exit_seen: Seen,
}

impl Harness {
    async fn start(bridge_key_valid: bool) -> Self {
        for _ in 0..5 {
            if let Some(h) = Self::try_start(bridge_key_valid).await {
                return h;
            }
        }
        panic!("client did not start after 5 attempts");
    }

    async fn try_start(bridge_key_valid: bool) -> Option<Self> {
        let proxy_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let dir = std::env::temp_dir().join(format!("vegvisir-bridge-test-{proxy_port}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let exit_db = dir.join("exit.db");
        let bridge_db = dir.join("bridge.db");
        let exit_key = keys::add_client(&exit_db, "alice").unwrap();
        let bridge_key = keys::add_client(&bridge_db, "alice").unwrap();
        let ck_exit = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let ck_bridge = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();

        let (exit_addr, exit_seen) =
            mock(Arc::new(KeyStore::open(&exit_db).unwrap()), &ck_exit, None).await;
        let (bridge_addr, bridge_seen) = mock(
            Arc::new(KeyStore::open(&bridge_db).unwrap()),
            &ck_bridge,
            Some(exit_addr),
        )
        .await;

        let mut bridge_secret = bridge_key.secret;
        if !bridge_key_valid {
            bridge_secret[0] ^= 0xff;
        }
        let profile = Profile {
            server: exit_addr.to_string(),
            sni: "localhost".into(),
            id: exit_key.id,
            secret: exit_key.secret,
            cert_pem: ck_exit.cert.pem(),
            bridge: Some(Bridge {
                server: bridge_addr.to_string(),
                sni: "localhost".into(),
                id: bridge_key.id,
                secret: bridge_secret,
                cert_pem: ck_bridge.cert.pem(),
            }),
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
            dir,
            bridge_seen,
            exit_seen,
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
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await.unwrap();
    let rest = match h[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await.unwrap();
            l[0] as usize + 2
        }
        other => panic!("bad address type {other} in SOCKS reply"),
    };
    let mut skip = vec![0u8; rest];
    s.read_exact(&mut skip).await.unwrap();
    (s, h[1])
}

#[tokio::test]
async fn bridge_never_sees_the_real_destination() {
    timeout(Duration::from_secs(20), async {
        let h = Harness::start(true).await;
        let (mut s, code) = socks_connect(h.proxy, "secret.example", 80).await;
        assert_eq!(code, 0);
        s.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        assert_eq!(
            *h.exit_seen.lock().unwrap(),
            vec![("secret.example".to_string(), 80)]
        );
        assert_eq!(
            *h.bridge_seen.lock().unwrap(),
            vec![("relay.invalid".to_string(), 443)]
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn wrong_bridge_credential_fails_and_exit_sees_nothing() {
    timeout(Duration::from_secs(20), async {
        let h = Harness::start(false).await;
        let (_s, code) = socks_connect(h.proxy, "secret.example", 80).await;
        assert_ne!(code, 0);
        assert!(h.exit_seen.lock().unwrap().is_empty());
    })
    .await
    .expect("test timed out");
}
