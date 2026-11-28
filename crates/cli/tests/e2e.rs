#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use escape_cli::transport::ClientTransport;
use escape_core::{Endpoint, mode_code_for};
use escape_proto::dns::Name;
use escape_proto::mode::{Transport, WireMode};
use escape_proto::raw;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn setup(mode: WireMode) -> (Endpoint, Endpoint) {
    let domain = Name::from_dotted("t.example.com").unwrap();
    let session = [0x11, 0x22, 0x33, 0x44];
    let mut client = Endpoint::client(domain.clone(), session, mode).unwrap();
    client.set_max_cwnd(64);
    client
        .set_mode(mode, mode_code_for(mode.downstream))
        .unwrap();
    client.auto_mode = false;
    client.next_caps_probe = f64::INFINITY;
    let mut server = Endpoint::server(domain, session, mode).unwrap();
    server.set_max_cwnd(64);
    (client, server)
}

async fn drive(mut client: Endpoint, mut transport: ClientTransport, expect: usize, tcp: bool) {
    let start = Instant::now();
    let mut buf = vec![0u8; 65535];
    for _ in 0..1000 {
        let now = start.elapsed().as_secs_f64();
        let queries = client.client_poll(now, 16);
        let sent = queries.len();
        for q in queries {
            transport.send(&q.wire).await.unwrap();
        }

        if tcp {
            for _ in 0..sent {
                let Ok(Ok(n)) = timeout(Duration::from_secs(1), transport.recv(&mut buf)).await
                else {
                    break;
                };
                let ev = client.client_on_response(&buf[..n], now).unwrap();
                assert!(ev.packets.len() <= 1);
                if client.bytes_out >= expect as u64 {
                    return;
                }
            }
        } else {
            loop {
                let Ok(Ok(n)) = timeout(Duration::from_millis(2), transport.recv(&mut buf)).await
                else {
                    break;
                };
                let ev = client.client_on_response(&buf[..n], now).unwrap();
                assert!(ev.packets.len() <= 1);
                if client.bytes_out >= expect as u64 {
                    return;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!(
        "did not receive echo: bytes_out={} expect={} tcp={}",
        client.bytes_out, expect, tcp
    );
}

#[tokio::test]
async fn udp_echo_roundtrip() {
    let mode = WireMode::udp_null(1232);
    let (client, server) = setup(mode);
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    let server = Arc::new(Mutex::new(server));
    let srv = server.clone();
    let sock_task = sock.clone();
    tokio::spawn(async move {
        let start = Instant::now();
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, peer)) = sock_task.recv_from(&mut buf).await else {
                break;
            };
            let now = start.elapsed().as_secs_f64();
            let reply = {
                let mut s = srv.lock().unwrap();
                s.server_on_query(&buf[..n], now, Transport::Udp).unwrap()
            };
            let _ = sock_task.send_to(&reply.wire, peer).await;
            if !reply.packets.is_empty() {
                let mut s = srv.lock().unwrap();
                for p in reply.packets {
                    s.queue_packet(&p).unwrap();
                }
            }
        }
    });

    let packet = payload(1000);
    let mut client = client;
    client.queue_packet(&packet).unwrap();
    let transport = ClientTransport::connect(addr, false).await.unwrap();
    drive(client, transport, packet.len(), false).await;
}

#[tokio::test]
async fn tcp_echo_roundtrip() {
    let mode = WireMode::tcp();
    let (client, server) = setup(mode);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Arc::new(Mutex::new(server));
    let srv = server.clone();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let start = Instant::now();
        loop {
            let mut len_buf = [0u8; 2];
            if stream.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            let mut buf = vec![0u8; len];
            if stream.read_exact(&mut buf).await.is_err() {
                break;
            }
            let now = start.elapsed().as_secs_f64();
            let reply = {
                let mut s = srv.lock().unwrap();
                s.server_on_query(&buf, now, Transport::Tcp).unwrap()
            };
            let n = reply.wire.len() as u16;
            if stream.write_all(&n.to_be_bytes()).await.is_err() {
                break;
            }
            if stream.write_all(&reply.wire).await.is_err() {
                break;
            }
            if !reply.packets.is_empty() {
                let mut s = srv.lock().unwrap();
                for p in reply.packets {
                    s.queue_packet(&p).unwrap();
                }
            }
        }
    });

    let packet = payload(2000);
    let mut client = client;
    client.queue_packet(&packet).unwrap();
    let transport = ClientTransport::connect(addr, true).await.unwrap();
    drive(client, transport, packet.len(), true).await;
}

#[test]
fn raw_frame_roundtrip() {
    let domain = Name::from_dotted("t.example.com").unwrap();
    let session = [0xAA, 0xBB, 0xCC, 0xDD];
    let mut client = Endpoint::client(domain.clone(), session, WireMode::fallback()).unwrap();
    client.set_max_cwnd(64);
    client.set_raw_mode(raw::SEG_SIZE);
    let mut server = Endpoint::server(domain, session, WireMode::fallback()).unwrap();
    server.set_max_cwnd(64);
    server.set_raw_mode(raw::SEG_SIZE);
    let packet = payload(2000);
    client.queue_packet(&packet).unwrap();
    let start = Instant::now();
    for _ in 0..500 {
        let now = start.elapsed().as_secs_f64();
        for frame in client.poll_raw(now, 16) {
            let wire = raw::encode(&session, &frame);
            let (_, f) = raw::decode(&wire).unwrap();
            let records = server.on_raw_frame(f, now).unwrap();
            for p in records.packets {
                server.queue_packet(&p).unwrap();
            }
        }
        for frame in server.poll_raw(now, 16) {
            let wire = raw::encode(&session, &frame);
            let (_, f) = raw::decode(&wire).unwrap();
            let records = client.on_raw_frame(f, now).unwrap();
            if client.bytes_out >= packet.len() as u64 {
                assert_eq!(records.packets.len(), 1);
                assert_eq!(records.packets[0], packet);
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("raw packet not delivered: {}", client.bytes_out);
}
