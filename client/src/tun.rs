//! TUN mode: TCP flows arriving on a TUN device become Vegvisir tunnels, and a
//! fake DNS server on the TUN address makes domain names reach Tor unresolved.
//! This module changes no routes; the device disappears when we exit.
use anyhow::{Context, Result, bail};
use futures::{SinkExt, StreamExt};
use netstack_smoltcp::{StackBuilder, TcpStream};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::Semaphore,
    time::timeout,
};
use tracing::{debug, info, warn};
use vegvisir_proto::session::{STATUS_OK, relay};

use crate::{
    CONNECT, Ctx, IDLE,
    dns::{self, FakeDns},
};

const MAX_FLOWS: usize = 1024;

/// The netstack reports two addresses per flow. Locally generated traffic has
/// our own TUN address as its source, so the destination is the other one.
fn pick_destination(a: SocketAddr, b: SocketAddr, own: Ipv4Addr) -> (SocketAddr, SocketAddr) {
    if b.ip() == IpAddr::V4(own) {
        (b, a)
    } else {
        (a, b)
    }
}

async fn flow(
    stream: TcpStream,
    first: SocketAddr,
    second: SocketAddr,
    own: Ipv4Addr,
    ctx: Arc<Ctx>,
    fake: Arc<FakeDns>,
) {
    let (src, dst) = pick_destination(first, second, own);
    let host = match dst.ip() {
        IpAddr::V4(v4) if FakeDns::in_range(v4) => match fake.lookup(v4) {
            Some(name) => name,
            None => {
                warn!("flow to unknown fake address {dst}; dropping");
                return;
            }
        },
        ip => ip.to_string(),
    };
    info!("flow {src} -> {dst} as {host}:{}", dst.port());
    match timeout(CONNECT, ctx.open(&host, dst.port())).await {
        Ok(Ok((tls, STATUS_OK))) => {
            let r = relay(stream, tls, IDLE).await;
            debug!("flow to {host} closed: {r:?}");
        }
        Ok(Ok((_, st))) => warn!("server refused {host}:{} (status {st})", dst.port()),
        Ok(Err(e)) => warn!("cannot open tunnel for {host}: {e:#}"),
        Err(_) => warn!("timed out opening tunnel for {host}"),
    }
}

pub async fn run(
    ctx: Arc<Ctx>,
    name: &str,
    address: Ipv4Addr,
    on_ready: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let mut cfg = tun::Configuration::default();
    cfg.tun_name(name)
        .address(address)
        .netmask(Ipv4Addr::new(255, 254, 0, 0))
        .mtu(1500)
        .up();
    let dev = tun::create_as_async(&cfg)
        .context("cannot create TUN device (needs root or CAP_NET_ADMIN)")?;
    let framed = dev.into_framed();

    let fake = Arc::new(FakeDns::new());
    let bind_hint =
        "cannot bind DNS on the TUN address port 53 (needs root or CAP_NET_BIND_SERVICE)";
    let udp = UdpSocket::bind((address, 53)).await.context(bind_hint)?;
    let tcp = TcpListener::bind((address, 53)).await.context(bind_hint)?;
    tokio::spawn(dns::serve_udp(udp, fake.clone()));
    tokio::spawn(dns::serve_tcp(tcp, fake.clone()));

    let (stack, runner, _udp, tcp_listener) = StackBuilder::default()
        .stack_buffer_size(512)
        .tcp_buffer_size(4096)
        .enable_udp(false)
        .enable_tcp(true)
        .enable_icmp(false)
        .mtu(1500)
        .build()
        .context("cannot build netstack")?;
    let mut listener = tcp_listener.context("TCP disabled in netstack")?;
    if let Some(runner) = runner {
        tokio::spawn(runner);
    }

    let (mut stack_sink, mut stack_stream) = stack.split();
    let (mut tun_sink, mut tun_stream) = framed.split();

    tokio::spawn(async move {
        while let Some(pkt) = stack_stream.next().await {
            if let Ok(pkt) = pkt
                && tun_sink.send(pkt).await.is_err()
            {
                break;
            }
        }
    });
    tokio::spawn(async move {
        while let Some(pkt) = tun_stream.next().await {
            if let Ok(pkt) = pkt
                && stack_sink.send(pkt).await.is_err()
            {
                break;
            }
        }
    });

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    on_ready()?;
    info!("TUN device {name} up at {address}, DNS on {address}:53; Ctrl+C to stop");
    let limit = Arc::new(Semaphore::new(MAX_FLOWS));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("shutting down");
                return Ok(());
            }
            _ = term.recv() => {
                info!("terminated");
                return Ok(());
            }
            next = listener.next() => {
                let Some((stream, first, second)) = next else { bail!("netstack stopped") };
                let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
                let (ctx, fake) = (ctx.clone(), fake.clone());
                tokio::spawn(async move {
                    flow(stream, first, second, address, ctx, fake).await;
                    drop(permit);
                });
            }
        }
    }
}
