#![allow(clippy::unwrap_used)]

//! Runs the real `escd` binary and talks DNS-over-TCP to it directly.

use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use escape_cli::transport::ClientTransport;
use escape_core::{Endpoint, mode_code_for};
use escape_proto::dns::Name;
use escape_proto::mode::WireMode;
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

const DOMAIN: &str = "t.example.com";

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The picked port was only checked for TCP; escd also binds UDP on it, so
/// retry on a new port if escd exits during startup.
async fn start_escd() -> (Server, SocketAddr) {
    for _ in 0..5 {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let child = Command::new(env!("CARGO_BIN_EXE_escd"))
            .args(["--listen", &addr.to_string(), "--domain", DOMAIN])
            .args(["--no-tun", "--echo"])
            .env("RUST_LOG", "warn")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn escd");
        let mut server = Server(child);
        for _ in 0..100 {
            if TcpStream::connect(addr).await.is_ok() {
                return (server, addr);
            }
            if !matches!(server.0.try_wait(), Ok(None)) {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    }
    panic!("escd did not start listening");
}

fn client() -> Endpoint {
    let mode = WireMode::tcp();
    let domain = Name::from_dotted(DOMAIN).unwrap();
    let mut c = Endpoint::client(domain, rand::random(), mode).unwrap();
    c.set_mode(mode, mode_code_for(mode.downstream)).unwrap();
    c.auto_mode = false;
    c.next_caps_probe = f64::INFINITY;
    c
}

/// Sends up to `max` queries and reads one response per query. When `deliver`
/// is false the responses are read but never shown to the client, as if lost.
async fn exchange(
    client: &mut Endpoint,
    link: &mut ClientTransport,
    start: Instant,
    max: usize,
    deliver: bool,
) -> Vec<Vec<u8>> {
    let queries = client.client_poll(start.elapsed().as_secs_f64(), max);
    for q in &queries {
        link.send(&q.wire).await.unwrap();
    }
    let mut buf = vec![0u8; 65535];
    let mut packets = Vec::new();
    for _ in &queries {
        let n = timeout(Duration::from_secs(2), link.recv(&mut buf))
            .await
            .expect("response timed out")
            .unwrap();
        if deliver {
            let ev = client
                .client_on_response(&buf[..n], start.elapsed().as_secs_f64())
                .unwrap();
            packets.extend(ev.packets);
        }
    }
    packets
}

async fn echo(client: &mut Endpoint, link: &mut ClientTransport, start: Instant, packet: &[u8]) {
    client.queue_packet(packet).unwrap();
    for _ in 0..200 {
        if exchange(client, link, start, 4, true)
            .await
            .iter()
            .any(|p| p == packet)
        {
            return;
        }
    }
    panic!("echo of {packet:?} not received");
}

/// Queues a packet and lets the server's echo of it be lost. The server
/// echoes after replying, so the echo rides on the next reply, which is
/// dropped.
async fn lose_echo(client: &mut Endpoint, link: &mut ClientTransport, start: Instant) {
    client.queue_packet(b"lost-once").unwrap();
    exchange(client, link, start, 1, true).await;
    exchange(client, link, start, 1, false).await;
}

/// Polls until the lost echo is retransmitted; returns how long that took.
async fn time_until_redelivered(
    client: &mut Endpoint,
    link: &mut ClientTransport,
    start: Instant,
) -> Duration {
    let since = Instant::now();
    loop {
        let got = exchange(client, link, start, 4, true).await;
        if got.iter().any(|p| p == b"lost-once") {
            return since.elapsed();
        }
        assert!(
            since.elapsed() < Duration::from_secs(10),
            "lost segment never retransmitted"
        );
        sleep(Duration::from_millis(5)).await;
    }
}

/// A recursive resolver opens and closes TCP connections to the server as it
/// likes, so one session's traffic spans several connections. The server must
/// keep retransmitting on the same schedule when a new connection appears.
#[tokio::test]
async fn retransmits_promptly_after_tcp_reconnect() {
    let (_server, addr) = start_escd().await;
    let start = Instant::now();
    let mut client = client();

    let mut first = ClientTransport::connect(addr, true).await.unwrap();
    echo(&mut client, &mut first, start, b"warm-up").await;
    // Keep polling like escc does, so the connection ages while the server's
    // round-trip estimate stays small.
    let warm = Instant::now();
    while warm.elapsed() < Duration::from_secs(2) {
        exchange(&mut client, &mut first, start, 1, true).await;
        sleep(Duration::from_millis(5)).await;
    }

    lose_echo(&mut client, &mut first, start).await;
    drop(first);
    let mut second = ClientTransport::connect(addr, true).await.unwrap();
    let took = time_until_redelivered(&mut client, &mut second, start).await;
    assert!(
        took < Duration::from_secs(1),
        "lost segment took {took:?} to be retransmitted after reconnecting"
    );
}

/// The server can only send when the client queries. A client that goes quiet
/// for a while must not make the server think the path is that slow.
#[tokio::test]
async fn retransmits_promptly_after_client_goes_quiet() {
    let (_server, addr) = start_escd().await;
    let start = Instant::now();
    let mut client = client();

    let mut link = ClientTransport::connect(addr, true).await.unwrap();
    echo(&mut client, &mut link, start, b"warm-up").await;
    sleep(Duration::from_secs(2)).await;
    echo(&mut client, &mut link, start, b"after-quiet").await;

    lose_echo(&mut client, &mut link, start).await;
    let took = time_until_redelivered(&mut client, &mut link, start).await;
    assert!(
        took < Duration::from_secs(1),
        "lost segment took {took:?} to be retransmitted after the client was quiet"
    );
}
