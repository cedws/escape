#![allow(clippy::unwrap_used)]

//! escc must ride out a failing link between it and the server instead of
//! exiting: a UDP port that briefly answers with ICMP "port unreachable", or a
//! DNS-over-TCP connection that gets closed (as resolvers routinely do).

use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

const DOMAIN: &str = "t.test";

struct Procs(Vec<Child>);

impl Drop for Procs {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Procs {
    fn escc_running(&mut self) -> bool {
        matches!(self.0[1].try_wait(), Ok(None))
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn local(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

async fn wait_tcp(addr: SocketAddr) {
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        sleep(Duration::from_millis(50)).await;
    }
    panic!("{addr} did not start listening");
}

fn spawn(bin: &str, args: &[String]) -> Child {
    Command::new(bin)
        .args(args)
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn")
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

/// `free_port` only proves the TCP port was free; escd also binds UDP on it,
/// so retry on a new port if escd exits during startup.
async fn start_escd() -> (Child, SocketAddr) {
    for _ in 0..5 {
        let addr = local(free_port());
        let mut escd = spawn(
            env!("CARGO_BIN_EXE_escd"),
            &strings(&[
                "--listen",
                &addr.to_string(),
                "--domain",
                DOMAIN,
                "--no-tun",
                "--socks-allow-private",
            ]),
        );
        for _ in 0..100 {
            if TcpStream::connect(addr).await.is_ok() {
                return (escd, addr);
            }
            if !matches!(escd.try_wait(), Ok(None)) {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        let _ = escd.kill();
        let _ = escd.wait();
    }
    panic!("escd did not start listening");
}

async fn start_escc(server: SocketAddr, mode: &str) -> (Child, SocketAddr) {
    let socks = local(free_port());
    let escc = spawn(
        env!("CARGO_BIN_EXE_escc"),
        &strings(&[
            "--domain",
            DOMAIN,
            "--server",
            &server.to_string(),
            "--mode",
            mode,
            "--no-tun",
            "--socks5-only",
            "--socks5",
            &socks.to_string(),
        ]),
    );
    wait_tcp(socks).await;
    (escc, socks)
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// Opens a SOCKS5 CONNECT to `target` and checks one echo round trip.
async fn socks_echo(socks: SocketAddr, target: SocketAddr, payload: &[u8]) {
    let attempt = async {
        let mut s = TcpStream::connect(socks).await?;
        s.write_all(&[5, 1, 0]).await?;
        let mut method = [0u8; 2];
        s.read_exact(&mut method).await?;
        let SocketAddr::V4(v4) = target else {
            unreachable!()
        };
        let mut req = vec![5, 1, 0, 1];
        req.extend_from_slice(&v4.ip().octets());
        req.extend_from_slice(&v4.port().to_be_bytes());
        s.write_all(&req).await?;
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).await?;
        assert_eq!(reply[1], 0, "SOCKS CONNECT failed");
        s.write_all(payload).await?;
        let mut back = vec![0u8; payload.len()];
        s.read_exact(&mut back).await?;
        assert_eq!(back, payload);
        std::io::Result::Ok(())
    };
    timeout(Duration::from_secs(15), attempt)
        .await
        .expect("SOCKS echo timed out")
        .expect("SOCKS echo failed");
}

/// Forwards UDP between escc and escd. Sending a duration on the returned
/// channel closes the client-facing port for that long, then reopens it.
async fn udp_relay(upstream: SocketAddr) -> (SocketAddr, mpsc::UnboundedSender<Duration>) {
    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = front.local_addr().unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    back.connect(upstream).await.unwrap();
    let (tx, mut outages) = mpsc::unbounded_channel::<Duration>();
    tokio::spawn(async move {
        let mut front = Some(front);
        let mut client: Option<SocketAddr> = None;
        let mut a = vec![0u8; 65535];
        let mut b = vec![0u8; 65535];
        loop {
            let sock = front.as_ref().unwrap();
            tokio::select! {
                Ok((n, peer)) = sock.recv_from(&mut a) => {
                    client = Some(peer);
                    let _ = back.send(&a[..n]).await;
                }
                Ok(n) = back.recv(&mut b) => {
                    if let Some(peer) = client {
                        let _ = sock.send_to(&b[..n], peer).await;
                    }
                }
                Some(outage) = outages.recv() => {
                    drop(front.take());
                    sleep(outage).await;
                    front = Some(UdpSocket::bind(addr).await.unwrap());
                }
            }
        }
    });
    (addr, tx)
}

/// Forwards TCP between escc and escd. `drop_all` closes every proxied
/// connection; new connections are accepted as before.
struct TcpProxy {
    addr: SocketAddr,
    conns: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl TcpProxy {
    async fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = Arc::new(Mutex::new(Vec::new()));
        let tracked = conns.clone();
        tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let handle = tokio::spawn(async move {
                    if let Ok(mut outbound) = TcpStream::connect(upstream).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
                tracked.lock().unwrap().push(handle);
            }
        });
        Self { addr, conns }
    }

    fn drop_all(&self) {
        for handle in self.conns.lock().unwrap().drain(..) {
            handle.abort();
        }
    }
}

#[tokio::test]
async fn escc_survives_icmp_port_unreachable() {
    let target = echo_server().await;
    let (escd, server) = start_escd().await;
    let (relay, outage) = udp_relay(server).await;
    let (escc, socks) = start_escc(relay, "txt1232").await;
    let mut procs = Procs(vec![escd, escc]);

    socks_echo(socks, target, b"before outage").await;
    outage.send(Duration::from_millis(500)).unwrap();
    sleep(Duration::from_millis(800)).await;

    assert!(procs.escc_running(), "escc exited after ICMP errors");
    socks_echo(socks, target, b"after outage").await;
}

#[tokio::test]
async fn escc_reconnects_dropped_tcp_link() {
    let target = echo_server().await;
    let (escd, server) = start_escd().await;
    let proxy = TcpProxy::start(server).await;
    let (escc, socks) = start_escc(proxy.addr, "tcp").await;
    let mut procs = Procs(vec![escd, escc]);

    socks_echo(socks, target, b"before drop").await;
    proxy.drop_all();
    sleep(Duration::from_millis(300)).await;

    assert!(procs.escc_running(), "escc exited when the TCP link closed");
    socks_echo(socks, target, b"after drop").await;
}
