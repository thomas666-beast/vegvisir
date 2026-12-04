//! Fake DNS: A queries get addresses from 198.19.0.0/16; we remember which
//! name each address stands for so the tunnel can ask Tor for the real name.
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};
use tracing::warn;

const BASE: u32 = u32::from_be_bytes([198, 19, 0, 0]);
const DEFAULT_POOL: u32 = 65_534;
const TTL: u32 = 30;
const TCP_STEP: Duration = Duration::from_secs(10);

struct Inner {
    next: u32,
    by_name: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, String>,
}

pub struct FakeDns {
    size: u32,
    inner: Mutex<Inner>,
}

impl FakeDns {
    pub fn new() -> Self {
        Self::with_size(DEFAULT_POOL)
    }

    pub fn with_size(size: u32) -> Self {
        Self {
            size,
            inner: Mutex::new(Inner {
                next: 0,
                by_name: HashMap::new(),
                by_ip: HashMap::new(),
            }),
        }
    }

    pub fn in_range(ip: Ipv4Addr) -> bool {
        let o = ip.octets();
        o[0] == 198 && o[1] == 19
    }

    /// Same name always gets the same address until the pool wraps around.
    pub fn allocate(&self, name: &str) -> Ipv4Addr {
        let mut g = self.inner.lock().unwrap();
        if let Some(ip) = g.by_name.get(name) {
            return *ip;
        }
        let ip = Ipv4Addr::from(BASE + 1 + g.next);
        g.next = (g.next + 1) % self.size;
        if let Some(old) = g.by_ip.insert(ip, name.to_string()) {
            g.by_name.remove(&old);
        }
        g.by_name.insert(name.to_string(), ip);
        ip
    }

    pub fn lookup(&self, ip: Ipv4Addr) -> Option<String> {
        self.inner.lock().unwrap().by_ip.get(&ip).cloned()
    }
}

struct Query {
    id: u16,
    rd: bool,
    name: String,
    qtype: u16,
    end: usize,
}

fn parse_query(p: &[u8]) -> Option<Query> {
    if p.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([p[0], p[1]]);
    let flags = u16::from_be_bytes([p[2], p[3]]);
    if flags & 0x8000 != 0 || (flags >> 11) & 0xf != 0 {
        return None;
    }
    if u16::from_be_bytes([p[4], p[5]]) != 1 {
        return None;
    }
    let mut i = 12;
    let mut name = String::new();
    loop {
        let len = *p.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        let label = p.get(i..i + len)?;
        i += len;
        if !label
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
        {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(label).ok()?);
        if name.len() > 253 {
            return None;
        }
    }
    if name.is_empty() {
        return None;
    }
    let qtype = u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?]);
    let qclass = u16::from_be_bytes([*p.get(i + 2)?, *p.get(i + 3)?]);
    if qclass != 1 {
        return None;
    }
    Some(Query {
        id,
        rd: flags & 0x0100 != 0,
        name: name.to_ascii_lowercase(),
        qtype,
        end: i + 4,
    })
}

/// Builds the reply for one DNS query, or None if it is malformed.
pub fn answer(fake: &FakeDns, req: &[u8]) -> Option<Vec<u8>> {
    let q = parse_query(req)?;
    let ip = (q.qtype == 1).then(|| fake.allocate(&q.name));
    let mut out = Vec::with_capacity(req.len() + 16);
    out.extend(q.id.to_be_bytes());
    let flags: u16 = 0x8000 | 0x0080 | if q.rd { 0x0100 } else { 0 };
    out.extend(flags.to_be_bytes());
    out.extend(1u16.to_be_bytes());
    out.extend(u16::from(ip.is_some()).to_be_bytes());
    out.extend([0u8; 4]);
    out.extend_from_slice(&req[12..q.end]);
    if let Some(ip) = ip {
        out.extend([0xC0, 0x0C, 0, 1, 0, 1]);
        out.extend(TTL.to_be_bytes());
        out.extend(4u16.to_be_bytes());
        out.extend(ip.octets());
    }
    Some(out)
}

pub async fn serve_udp(sock: UdpSocket, fake: Arc<FakeDns>) {
    let mut buf = [0u8; 1500];
    loop {
        match sock.recv_from(&mut buf).await {
            Ok((n, peer)) => {
                if let Some(resp) = answer(&fake, &buf[..n]) {
                    let _ = sock.send_to(&resp, peer).await;
                }
            }
            Err(e) => {
                warn!("dns udp recv failed: {e}");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn tcp_conn(mut s: TcpStream, fake: Arc<FakeDns>) -> Option<()> {
    for _ in 0..16 {
        let mut len = [0u8; 2];
        timeout(TCP_STEP, s.read_exact(&mut len)).await.ok()?.ok()?;
        let n = u16::from_be_bytes(len) as usize;
        if n == 0 || n > 4096 {
            return None;
        }
        let mut msg = vec![0u8; n];
        timeout(TCP_STEP, s.read_exact(&mut msg)).await.ok()?.ok()?;
        let resp = answer(&fake, &msg)?;
        s.write_all(&(resp.len() as u16).to_be_bytes()).await.ok()?;
        s.write_all(&resp).await.ok()?;
    }
    Some(())
}

pub async fn serve_tcp(listener: TcpListener, fake: Arc<FakeDns>) {
    loop {
        match listener.accept().await {
            Ok((s, _)) => {
                let fake = fake.clone();
                tokio::spawn(async move {
                    let _ = tcp_conn(s, fake).await;
                });
            }
            Err(e) => {
                warn!("dns tcp accept failed: {e}");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend(label.as_bytes());
        }
        q.push(0);
        q.extend(qtype.to_be_bytes());
        q.extend(1u16.to_be_bytes());
        q
    }

    fn an_ip(resp: &[u8]) -> Ipv4Addr {
        let n = resp.len();
        Ipv4Addr::new(resp[n - 4], resp[n - 3], resp[n - 2], resp[n - 1])
    }

    #[test]
    fn a_query_gets_fake_address_and_name_is_remembered() {
        let fake = FakeDns::new();
        let r = answer(&fake, &query("Example.COM", 1)).unwrap();
        assert_eq!(&r[0..2], &[0x12, 0x34]);
        assert_eq!(r[2] & 0x80, 0x80);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1);
        let ip = an_ip(&r);
        assert!(FakeDns::in_range(ip));
        assert_eq!(fake.lookup(ip).as_deref(), Some("example.com"));
    }

    #[test]
    fn same_name_same_address_different_names_differ() {
        let fake = FakeDns::new();
        let a = an_ip(&answer(&fake, &query("a.example", 1)).unwrap());
        let a2 = an_ip(&answer(&fake, &query("a.example", 1)).unwrap());
        let b = an_ip(&answer(&fake, &query("b.example", 1)).unwrap());
        assert_eq!(a, a2);
        assert_ne!(a, b);
    }

    #[test]
    fn aaaa_gets_empty_noerror_answer() {
        let fake = FakeDns::new();
        let r = answer(&fake, &query("example.com", 28)).unwrap();
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0);
        assert_eq!(r[3] & 0x0f, 0);
        assert!(fake.lookup(Ipv4Addr::new(198, 19, 0, 1)).is_none());
    }

    #[test]
    fn malformed_queries_are_dropped() {
        let fake = FakeDns::new();
        assert!(answer(&fake, &[1, 2, 3]).is_none());
        let mut compressed = query("example.com", 1);
        compressed[12] = 0xC0;
        assert!(answer(&fake, &compressed).is_none());
        let mut response = query("example.com", 1);
        response[2] |= 0x80;
        assert!(answer(&fake, &response).is_none());
        let mut truncated = query("example.com", 1);
        truncated.truncate(truncated.len() - 3);
        assert!(answer(&fake, &truncated).is_none());
        assert!(answer(&fake, &query("bad name.com", 1)).is_none());
    }

    #[test]
    fn pool_wraps_and_evicts_oldest_mapping() {
        let fake = FakeDns::with_size(2);
        let a = fake.allocate("a.example");
        let _b = fake.allocate("b.example");
        let c = fake.allocate("c.example");
        assert_eq!(a, c);
        assert_eq!(fake.lookup(a).as_deref(), Some("c.example"));
        assert_ne!(fake.allocate("a.example"), c);
    }
}
