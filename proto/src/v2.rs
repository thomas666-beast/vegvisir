//! Request format v2: carries a key id so each client has its own secret.
use super::{H, Replay, SKEW_SECS, now, take};
use crate::keys::KeyStore;
use anyhow::{Result, anyhow, bail};
use hmac::Mac;
use rand::{Rng, RngCore};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const VER2: u8 = 2;
const MAX_PAD: usize = 1024;

#[derive(Debug)]
pub struct Request {
    pub client_id: [u8; 8],
    pub host: String,
    pub port: u16,
}

pub fn encode_v2(id: &[u8; 8], secret: &[u8], host: &str, port: u16) -> Result<Vec<u8>> {
    encode_v2_at(id, secret, host, port, now())
}

pub fn encode_v2_at(
    id: &[u8; 8],
    secret: &[u8],
    host: &str,
    port: u16,
    ts: u64,
) -> Result<Vec<u8>> {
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

    let mut b = vec![VER2];
    b.extend(id);
    b.extend(ts.to_be_bytes());
    b.extend(nonce);
    b.push(h.len() as u8);
    b.extend(h);
    b.extend(port.to_be_bytes());
    b.extend((pad_len as u16).to_be_bytes());
    b.extend(pad);

    let mut mac = H::new_from_slice(secret)?;
    mac.update(&b);
    b.extend(mac.finalize().into_bytes());
    Ok(b)
}

/// Reads one request. Every byte consumed is appended to `raw`, on success and
/// on failure, so the caller can replay it to the decoy site.
pub async fn decode_v2<R: AsyncRead + Unpin>(
    r: &mut R,
    raw: &mut Vec<u8>,
    store: &KeyStore,
    replay: &Replay,
) -> Result<Request> {
    if take(r, raw, 1).await?[0] != VER2 {
        bail!("bad version");
    }
    let id: [u8; 8] = take(r, raw, 8).await?.try_into().unwrap();
    let ts = u64::from_be_bytes(take(r, raw, 8).await?.try_into().unwrap());
    let nonce: [u8; 16] = take(r, raw, 16).await?.try_into().unwrap();
    let n = take(r, raw, 1).await?[0] as usize;
    let host = take(r, raw, n).await?;
    let port = u16::from_be_bytes(take(r, raw, 2).await?.try_into().unwrap());
    let pad = u16::from_be_bytes(take(r, raw, 2).await?.try_into().unwrap()) as usize;
    if pad > MAX_PAD {
        bail!("padding too large");
    }
    take(r, raw, pad).await?;

    let mut tag = [0u8; 32];
    r.read_exact(&mut tag).await?;

    let key = store.lookup(&id);
    let zero = [0u8; 32];
    let secret: &[u8] = key.as_ref().map(|k| &k.secret[..]).unwrap_or(&zero);
    let mut mac = H::new_from_slice(secret)?;
    mac.update(raw);
    let mac_ok = mac.verify_slice(&tag).is_ok();
    raw.extend_from_slice(&tag);

    if key.is_none() || !mac_ok {
        bail!("auth failed");
    }
    if now().abs_diff(ts) > SKEW_SECS {
        bail!("clock skew");
    }
    if !replay.fresh(nonce) {
        bail!("replay");
    }
    let host = String::from_utf8(host).map_err(|_| anyhow!("host not utf8"))?;
    Ok(Request {
        client_id: id,
        host,
        port,
    })
}
