//! Vegvisir request format: authenticated, replay-protected, padded.
pub mod keys;
pub mod profile;
pub mod session;
pub mod v2;
pub use v2::{Request, decode_v2, encode_v2, encode_v2_at};

use anyhow::{Result, anyhow, bail};
use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use sha2::Sha256;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncReadExt};

type H = Hmac<Sha256>;

pub const VER: u8 = 1;
pub const SKEW_SECS: u64 = 60;
const MAX_PAD: usize = 1024;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before 1970")
        .as_secs()
}

pub fn encode(key: &[u8], host: &str, port: u16) -> Result<Vec<u8>> {
    encode_at(key, host, port, now())
}

pub fn encode_at(key: &[u8], host: &str, port: u16, ts: u64) -> Result<Vec<u8>> {
    let h = host.as_bytes();
    if h.is_empty() || h.len() > 255 {
        bail!("host must be 1..=255 bytes");
    }
    let mut rng = rand::thread_rng();
    let mut nonce = [0u8; 16];
    rng.fill_bytes(&mut nonce);
    let pad_len: usize = rng.gen_range(0..512);
    let mut pad = vec![0u8; pad_len];
    rng.fill_bytes(&mut pad);

    let mut b = vec![VER];
    b.extend(ts.to_be_bytes());
    b.extend(nonce);
    b.push(h.len() as u8);
    b.extend(h);
    b.extend(port.to_be_bytes());
    b.extend((pad_len as u16).to_be_bytes());
    b.extend(pad);

    let mut mac = H::new_from_slice(key)?;
    mac.update(&b);
    b.extend(mac.finalize().into_bytes());
    Ok(b)
}

#[derive(Default)]
pub struct Replay(Mutex<HashMap<[u8; 16], u64>>);

impl Replay {
    pub fn new() -> Self {
        Self::default()
    }

    fn fresh(&self, nonce: [u8; 16]) -> bool {
        let t = now();
        let mut m = self.0.lock().unwrap();
        m.retain(|_, seen| *seen + 2 * SKEW_SECS > t);
        m.insert(nonce, t).is_none()
    }
}

async fn take<R: AsyncRead + Unpin>(r: &mut R, raw: &mut Vec<u8>, n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).await?;
    raw.extend_from_slice(&buf);
    Ok(buf)
}

pub async fn decode<R: AsyncRead + Unpin>(
    r: &mut R,
    key: &[u8],
    replay: &Replay,
) -> Result<(String, u16)> {
    let mut raw = Vec::new();
    if take(r, &mut raw, 1).await?[0] != VER {
        bail!("bad version");
    }
    let ts = u64::from_be_bytes(take(r, &mut raw, 8).await?.try_into().unwrap());
    let nonce: [u8; 16] = take(r, &mut raw, 16).await?.try_into().unwrap();
    let n = take(r, &mut raw, 1).await?[0] as usize;
    let host = take(r, &mut raw, n).await?;
    let port = u16::from_be_bytes(take(r, &mut raw, 2).await?.try_into().unwrap());
    let pad = u16::from_be_bytes(take(r, &mut raw, 2).await?.try_into().unwrap()) as usize;
    if pad > MAX_PAD {
        bail!("padding too large");
    }
    take(r, &mut raw, pad).await?;

    let mut tag = [0u8; 32];
    r.read_exact(&mut tag).await?;
    let mut mac = H::new_from_slice(key)?;
    mac.update(&raw);
    mac.verify_slice(&tag).map_err(|_| anyhow!("bad mac"))?;

    if now().abs_diff(ts) > SKEW_SECS {
        bail!("clock skew");
    }
    if !replay.fresh(nonce) {
        bail!("replay");
    }
    let host = String::from_utf8(host).map_err(|_| anyhow!("host not utf8"))?;
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: &[u8] = b"test-key-0123456789";

    async fn dec(bytes: &[u8], key: &[u8], rp: &Replay) -> Result<(String, u16)> {
        let mut cur = bytes;
        decode(&mut cur, key, rp).await
    }

    #[tokio::test]
    async fn roundtrip() {
        let b = encode(KEY, "example.com", 443).unwrap();
        let got = dec(&b, KEY, &Replay::new()).await.unwrap();
        assert_eq!(got, ("example.com".to_string(), 443));
    }

    #[tokio::test]
    async fn wrong_key_rejected() {
        let b = encode(KEY, "example.com", 443).unwrap();
        assert!(dec(&b, b"other-key", &Replay::new()).await.is_err());
    }

    #[tokio::test]
    async fn tamper_rejected() {
        let mut b = encode(KEY, "example.com", 443).unwrap();
        b[27] ^= 0x01;
        assert!(dec(&b, KEY, &Replay::new()).await.is_err());
    }

    #[tokio::test]
    async fn replay_rejected() {
        let b = encode(KEY, "example.com", 443).unwrap();
        let rp = Replay::new();
        assert!(dec(&b, KEY, &rp).await.is_ok());
        let e = dec(&b, KEY, &rp).await.unwrap_err();
        assert!(e.to_string().contains("replay"));
    }

    #[tokio::test]
    async fn old_timestamp_rejected() {
        let b = encode_at(KEY, "example.com", 443, now() - 3600).unwrap();
        let e = dec(&b, KEY, &Replay::new()).await.unwrap_err();
        assert!(e.to_string().contains("skew"));
    }

    #[tokio::test]
    async fn truncated_rejected() {
        let b = encode(KEY, "example.com", 443).unwrap();
        assert!(dec(&b[..b.len() - 5], KEY, &Replay::new()).await.is_err());
    }

    #[test]
    fn bad_host_rejected() {
        assert!(encode(KEY, "", 80).is_err());
        assert!(encode(KEY, &"a".repeat(256), 80).is_err());
    }
}
