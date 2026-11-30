#![allow(clippy::unwrap_used)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

struct Harness {
    children: Vec<Child>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

async fn wait_tcp(addr: SocketAddr) -> bool {
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return true;
        }
        sleep(Duration::from_millis(50)).await;
    }
    false
}

/// Waits for `child` to accept TCP on `addr`; gives up early if it exits.
async fn wait_child_tcp(child: &mut Child, addr: SocketAddr) -> bool {
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return true;
        }
        if !matches!(child.try_wait(), Ok(None)) {
            return false;
        }
        sleep(Duration::from_millis(50)).await;
    }
    false
}

/// `free_port` only proves the TCP port was free; escd also binds UDP on it,
/// which can collide with another test's ephemeral UDP socket. Retry on a new
/// port when escd exits during startup.
async fn spawn_escd(extra_escd: &[&str]) -> (Child, SocketAddr) {
    for _ in 0..5 {
        let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
        let mut escd = Command::new(env!("CARGO_BIN_EXE_escd"));
        escd.args([
            "--listen",
            &server_addr.to_string(),
            "--domain",
            "t.test",
            "--no-tun",
        ]);
        escd.args(extra_escd);
        escd.env("RUST_LOG", "warn");
        escd.stdout(Stdio::null()).stderr(Stdio::null());
        let mut escd = escd.spawn().expect("spawn escd");
        if wait_child_tcp(&mut escd, server_addr).await {
            return (escd, server_addr);
        }
        let _ = escd.kill();
        let _ = escd.wait();
    }
    panic!("escd did not start listening");
}

async fn start(extra_escd: &[&str], mode: &str, extra_escc: &[&str]) -> (Harness, SocketAddr) {
    let (escd, server_addr) = spawn_escd(extra_escd).await;
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));

    let mut escc = Command::new(env!("CARGO_BIN_EXE_escc"));
    escc.args([
        "--domain",
        "t.test",
        "--server",
        &server_addr.to_string(),
        "--mode",
        mode,
        "--no-tun",
        "--socks5-only",
        "--socks5",
        &socks_addr.to_string(),
    ]);
    escc.args(extra_escc);
    escc.env("RUST_LOG", "warn");
    escc.stdout(Stdio::null()).stderr(Stdio::null());
    let escc = escc.spawn().expect("spawn escc");

    let harness = Harness {
        children: vec![escd, escc],
    };
    assert!(wait_tcp(socks_addr).await, "escc socks did not start");
    (harness, socks_addr)
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn socks_connect(proxy: SocketAddr, target: &SocksTarget) -> io::Result<(TcpStream, u8)> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method != [5, 0] {
        return Err(io::Error::other("no acceptable auth method"));
    }
    let mut request = vec![5, 1, 0];
    target.encode(&mut request);
    stream.write_all(&request).await?;
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    let reply = header[1];
    let mut rest = match header[3] {
        1 => vec![0u8; 6],
        4 => vec![0u8; 18],
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            vec![0u8; len[0] as usize + 2]
        }
        _ => return Err(io::Error::other("bad reply atyp")),
    };
    stream.read_exact(&mut rest).await?;
    Ok((stream, reply))
}

enum SocksTarget {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl SocksTarget {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            SocksTarget::Ip(addr) => match addr.ip() {
                IpAddr::V4(v4) => {
                    out.push(1);
                    out.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    out.push(4);
                    out.extend_from_slice(&v6.octets());
                }
            },
            SocksTarget::Domain(name, _) => {
                out.push(3);
                out.push(name.len() as u8);
                out.extend_from_slice(name.as_bytes());
            }
        }
        let port = match self {
            SocksTarget::Ip(addr) => addr.port(),
            SocksTarget::Domain(_, port) => *port,
        };
        out.extend_from_slice(&port.to_be_bytes());
    }
}

async fn roundtrip(stream: &mut TcpStream, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut buf))
        .await
        .expect("echo timed out")
        .expect("echo read");
    assert_eq!(buf, payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_connect_direct_tcp() {
    let (_h, proxy) = start(&["--socks-allow-private"], "tcp", &[]).await;
    let echo = echo_server().await;
    let (mut stream, reply) = socks_connect(proxy, &SocksTarget::Ip(echo)).await.unwrap();
    assert_eq!(reply, 0);
    roundtrip(&mut stream, b"hello over socks").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_domain_target() {
    let (_h, proxy) = start(&["--socks-allow-private"], "tcp", &[]).await;
    let echo = echo_server().await;
    let target = SocksTarget::Domain("127.0.0.1".into(), echo.port());
    let (mut stream, reply) = socks_connect(proxy, &target).await.unwrap();
    assert_eq!(reply, 0);
    roundtrip(&mut stream, b"domain address type").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_connection_refused() {
    let (_h, proxy) = start(&["--socks-allow-private"], "tcp", &[]).await;
    let dead = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let (_stream, reply) = socks_connect(proxy, &SocksTarget::Ip(dead)).await.unwrap();
    assert_eq!(reply, 0x05);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_acl_denied() {
    let (_h, proxy) = start(&[], "tcp", &[]).await;
    let echo = echo_server().await;
    let (_stream, reply) = socks_connect(proxy, &SocksTarget::Ip(echo)).await.unwrap();
    assert_eq!(reply, 0x02);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_concurrent_streams() {
    let (_h, proxy) = start(&["--socks-allow-private"], "tcp", &[]).await;
    let echo = echo_server().await;
    let mut handles = Vec::new();
    for i in 0..4u8 {
        let target = SocksTarget::Ip(echo);
        handles.push(tokio::spawn(async move {
            let (mut stream, reply) = socks_connect(proxy, &target).await.unwrap();
            assert_eq!(reply, 0);
            let payload = vec![i; 4096];
            roundtrip(&mut stream, &payload).await;
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_over_dns_mode() {
    let (_h, proxy) = start(&["--socks-allow-private"], "txt4096", &[]).await;
    let echo = echo_server().await;
    let (mut stream, reply) = socks_connect(proxy, &SocksTarget::Ip(echo)).await.unwrap();
    assert_eq!(reply, 0);
    roundtrip(&mut stream, b"dns mode payload").await;
}

async fn socks_connect_auth(
    proxy: SocketAddr,
    target: &SocksTarget,
    user: &str,
    pass: &str,
) -> io::Result<(TcpStream, u8)> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 2]).await?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method != [5, 2] {
        return Err(io::Error::other("auth method rejected"));
    }
    let mut auth = vec![1, user.len() as u8];
    auth.extend_from_slice(user.as_bytes());
    auth.push(pass.len() as u8);
    auth.extend_from_slice(pass.as_bytes());
    stream.write_all(&auth).await?;
    let mut status = [0u8; 2];
    stream.read_exact(&mut status).await?;
    if status[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "auth failed",
        ));
    }
    let mut request = vec![5, 1, 0];
    target.encode(&mut request);
    stream.write_all(&request).await?;
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    let mut rest = vec![0u8; 6];
    if header[3] == 1 {
        stream.read_exact(&mut rest).await?;
    }
    Ok((stream, header[1]))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_username_password_auth() {
    let (_h, proxy) = start(
        &["--socks-allow-private"],
        "tcp",
        &["--socks5-user", "alice", "--socks5-pass", "secret"],
    )
    .await;
    let echo = echo_server().await;
    let (mut stream, reply) = socks_connect_auth(proxy, &SocksTarget::Ip(echo), "alice", "secret")
        .await
        .unwrap();
    assert_eq!(reply, 0);
    roundtrip(&mut stream, b"authenticated").await;

    assert!(
        socks_connect_auth(proxy, &SocksTarget::Ip(echo), "alice", "wrong")
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_slow_reader_flow_control() {
    let (_h, proxy) = start(&["--socks-allow-private"], "tcp", &[]).await;
    let echo = echo_server().await;
    let (stream, reply) = socks_connect(proxy, &SocksTarget::Ip(echo)).await.unwrap();
    assert_eq!(reply, 0);
    let (mut reader, mut writer) = stream.into_split();
    let payload = vec![0x5Au8; 512 * 1024];
    let expected = payload.clone();
    let send = tokio::spawn(async move {
        writer.write_all(&payload).await.unwrap();
    });
    sleep(Duration::from_millis(300)).await;
    let mut got = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(60), reader.read_exact(&mut got))
        .await
        .expect("slow read timed out")
        .expect("slow read");
    assert_eq!(got, expected);
    send.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_with_key() {
    let (_h, proxy) = start(
        &["--socks-allow-private", "--key", "shared secret"],
        "tcp",
        &["--key", "shared secret"],
    )
    .await;
    let echo = echo_server().await;
    let (mut stream, reply) = socks_connect(proxy, &SocksTarget::Ip(echo)).await.unwrap();
    assert_eq!(reply, 0);
    roundtrip(&mut stream, b"encrypted socks payload").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_with_key_over_dns() {
    let (_h, proxy) = start(
        &["--socks-allow-private", "--key", "shared secret"],
        "txt4096",
        &["--key", "shared secret"],
    )
    .await;
    let echo = echo_server().await;
    let (mut stream, reply) = socks_connect(proxy, &SocksTarget::Ip(echo)).await.unwrap();
    assert_eq!(reply, 0);
    roundtrip(&mut stream, b"encrypted dns payload").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_key_mismatch_rejected() {
    let (_h, proxy) = start(
        &["--socks-allow-private", "--key", "server key"],
        "tcp",
        &["--key", "client key"],
    )
    .await;
    let echo = echo_server().await;
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        socks_connect(proxy, &SocksTarget::Ip(echo)),
    )
    .await;
    match result {
        Err(_) => {}
        Ok(Err(_)) => {}
        Ok(Ok((_stream, reply))) => panic!("unexpected SOCKS reply {reply}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_plaintext_client_rejected_by_keyed_server() {
    let (_h, proxy) = start(
        &["--socks-allow-private", "--key", "server key"],
        "tcp",
        &[],
    )
    .await;
    let echo = echo_server().await;
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        socks_connect(proxy, &SocksTarget::Ip(echo)),
    )
    .await;
    match result {
        Err(_) => {}
        Ok(Err(_)) => {}
        Ok(Ok((_stream, reply))) => panic!("unexpected SOCKS reply {reply}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_auto_raw_with_key() {
    let (_h, proxy) = start(
        &["--socks-allow-private", "--key", "shared secret"],
        "auto",
        &["--key", "shared secret"],
    )
    .await;
    let echo = echo_server().await;
    let (mut stream, reply) = socks_connect(proxy, &SocksTarget::Ip(echo)).await.unwrap();
    assert_eq!(reply, 0);
    roundtrip(&mut stream, &[0xAB; 64 * 1024]).await;
}
