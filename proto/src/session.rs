//! Post-auth session helpers: status codes and an idle-aware relay.
use std::{
    io,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    time::sleep,
};

/// Status byte sent by the server after auth; values match SOCKS5 reply codes.
pub const STATUS_OK: u8 = 0;
pub const STATUS_FAILED: u8 = 1;
pub const STATUS_TIMEOUT: u8 = 6;

async fn pump<R, W>(mut r: R, mut w: W, last: &AtomicU64, start: Instant) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            let _ = w.shutdown().await;
            return Ok(());
        }
        last.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
        w.write_all(&buf[..n]).await?;
        last.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
}

/// Copy both ways; fail with TimedOut if nothing moves in either direction for `idle`.
pub async fn relay<A, B>(a: A, b: B, idle: Duration) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let start = Instant::now();
    let last = AtomicU64::new(0);
    let (ar, aw) = split(a);
    let (br, bw) = split(b);
    let tick = (idle / 4).max(Duration::from_millis(50));
    let idle_ms = idle.as_millis() as u64;

    let pumps = async {
        tokio::try_join!(pump(ar, bw, &last, start), pump(br, aw, &last, start)).map(|_| ())
    };
    let watchdog = async {
        loop {
            sleep(tick).await;
            let quiet =
                (start.elapsed().as_millis() as u64).saturating_sub(last.load(Ordering::Relaxed));
            if quiet > idle_ms {
                return Err::<(), io::Error>(io::ErrorKind::TimedOut.into());
            }
        }
    };
    tokio::select! {
        r = pumps => r,
        r = watchdog => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn relays_both_ways() {
        let (mut c1, s1) = duplex(1024);
        let (s2, mut c2) = duplex(1024);
        let h = tokio::spawn(relay(s1, s2, Duration::from_secs(5)));
        let mut b = [0u8; 4];
        c1.write_all(b"ping").await.unwrap();
        c2.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ping");
        c2.write_all(b"pong").await.unwrap();
        c1.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"pong");
        drop(c1);
        drop(c2);
        assert!(h.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn idle_times_out() {
        let (_c1, s1) = duplex(64);
        let (s2, _c2) = duplex(64);
        let e = relay(s1, s2, Duration::from_millis(300)).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    }
}
