use std::{fs, path::PathBuf};
use vegvisir_proto::{
    Replay, Request, decode_v2, encode_v2, encode_v2_at,
    keys::{self, KeyStore},
    now,
};

fn tmp_db(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vegvisir-proto-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d.join("clients.db")
}

async fn dec(bytes: &[u8], store: &KeyStore, rp: &Replay) -> (anyhow::Result<Request>, Vec<u8>) {
    let mut cur = bytes;
    let mut raw = Vec::new();
    let r = decode_v2(&mut cur, &mut raw, store, rp).await;
    (r, raw)
}

#[tokio::test]
async fn roundtrip_and_raw_capture() {
    let db = tmp_db("rt");
    let k = keys::add_client(&db, "alice").unwrap();
    let store = KeyStore::open(&db).unwrap();
    let b = encode_v2(&k.id, &k.secret, "example.com", 443).unwrap();
    let (r, raw) = dec(&b, &store, &Replay::new()).await;
    let r = r.unwrap();
    assert_eq!(r.host, "example.com");
    assert_eq!(r.port, 443);
    assert_eq!(r.client_id, k.id);
    assert_eq!(raw, b);
}

#[tokio::test]
async fn wrong_secret_rejected_and_bytes_captured() {
    let db = tmp_db("ws");
    let k = keys::add_client(&db, "alice").unwrap();
    let store = KeyStore::open(&db).unwrap();
    let b = encode_v2(&k.id, &[7u8; 32], "example.com", 443).unwrap();
    let (r, raw) = dec(&b, &store, &Replay::new()).await;
    assert!(r.is_err());
    assert_eq!(raw, b);
}

#[tokio::test]
async fn unknown_key_id_rejected() {
    let db = tmp_db("uk");
    let k = keys::add_client(&db, "alice").unwrap();
    let store = KeyStore::open(&db).unwrap();
    let b = encode_v2(&[9u8; 8], &k.secret, "example.com", 443).unwrap();
    let (r, raw) = dec(&b, &store, &Replay::new()).await;
    assert!(r.is_err());
    assert_eq!(raw, b);
}

#[tokio::test]
async fn revocation_is_live_without_reopening_store() {
    let db = tmp_db("rv");
    let k = keys::add_client(&db, "alice").unwrap();
    let store = KeyStore::open(&db).unwrap();
    let rp = Replay::new();

    let b1 = encode_v2(&k.id, &k.secret, "example.com", 443).unwrap();
    assert!(dec(&b1, &store, &rp).await.0.is_ok());

    assert!(keys::revoke(&db, "alice").unwrap());

    let b2 = encode_v2(&k.id, &k.secret, "example.com", 443).unwrap();
    assert!(dec(&b2, &store, &rp).await.0.is_err());
}

#[tokio::test]
async fn revoking_one_client_keeps_the_other() {
    let db = tmp_db("two");
    let a = keys::add_client(&db, "alice").unwrap();
    let b = keys::add_client(&db, "bob").unwrap();
    let store = KeyStore::open(&db).unwrap();
    let rp = Replay::new();
    keys::revoke(&db, "alice").unwrap();

    let ra = encode_v2(&a.id, &a.secret, "a.example", 80).unwrap();
    let rb = encode_v2(&b.id, &b.secret, "b.example", 80).unwrap();
    assert!(dec(&ra, &store, &rp).await.0.is_err());
    assert_eq!(dec(&rb, &store, &rp).await.0.unwrap().host, "b.example");
}

#[tokio::test]
async fn replay_rejected() {
    let db = tmp_db("rp");
    let k = keys::add_client(&db, "alice").unwrap();
    let store = KeyStore::open(&db).unwrap();
    let rp = Replay::new();
    let b = encode_v2(&k.id, &k.secret, "example.com", 443).unwrap();
    assert!(dec(&b, &store, &rp).await.0.is_ok());
    assert!(dec(&b, &store, &rp).await.0.is_err());
}

#[tokio::test]
async fn clock_skew_rejected() {
    let db = tmp_db("sk");
    let k = keys::add_client(&db, "alice").unwrap();
    let store = KeyStore::open(&db).unwrap();
    let b = encode_v2_at(&k.id, &k.secret, "example.com", 443, now() - 1000).unwrap();
    assert!(dec(&b, &store, &Replay::new()).await.0.is_err());
}

#[test]
fn key_file_rules() {
    let db = tmp_db("kf");
    assert!(keys::list(&db).unwrap().is_empty());
    keys::add_client(&db, "alice").unwrap();
    assert!(keys::add_client(&db, "alice").is_err());
    assert!(keys::add_client(&db, "bad name").is_err());
    assert!(keys::add_client(&db, "").is_err());
    assert_eq!(keys::list(&db).unwrap().len(), 1);
    assert!(!keys::revoke(&db, "nobody").unwrap());
    assert!(keys::revoke(&db, "alice").unwrap());
    assert!(keys::list(&db).unwrap()[0].revoked);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&db).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
