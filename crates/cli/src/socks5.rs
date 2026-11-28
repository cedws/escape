use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use escape_proto::mux::{
    Address, FIN_READ, FIN_WRITE, REPLY_ADDRESS_NOT_SUPPORTED, REPLY_COMMAND_NOT_SUPPORTED,
    REPLY_SUCCESS,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const SOCKS_VERSION: u8 = 5;
const AUTH_VERSION: u8 = 1;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;

#[derive(Clone, Debug, Default)]
pub struct Socks5Config {
    pub user: Option<String>,
    pub pass: Option<String>,
}

pub enum ClientCommand {
    Open {
        stream_id: u32,
        address: Address,
        port: u16,
        events: mpsc::UnboundedSender<StreamEvent>,
    },
    Data {
        stream_id: u32,
        data: Vec<u8>,
    },
    Fin {
        stream_id: u32,
        flags: u8,
    },
    Consumed {
        stream_id: u32,
        n: u32,
    },
    Reset {
        stream_id: u32,
        reason: u8,
    },
    Close {
        stream_id: u32,
    },
}

#[derive(Debug)]
pub enum StreamEvent {
    Opened {
        address: Address,
        port: u16,
        credit: u32,
    },
    OpenFailed {
        reply: u8,
        reason: String,
    },
    Data(Vec<u8>),
    Window(u32),
    Fin(u8),
    Reset(u8),
}

pub async fn run_listener(
    listener: TcpListener,
    cfg: Socks5Config,
    cmd_tx: mpsc::UnboundedSender<ClientCommand>,
) -> io::Result<()> {
    let next_id = Arc::new(AtomicU32::new(1));
    loop {
        let (stream, peer) = listener.accept().await?;
        let cfg = cfg.clone();
        let cmd_tx = cmd_tx.clone();
        let stream_id = next_id.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, stream_id, cfg, cmd_tx).await {
                tracing::debug!("socks5 {peer}: {e}");
            }
        });
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    stream_id: u32,
    cfg: Socks5Config,
    cmd_tx: mpsc::UnboundedSender<ClientCommand>,
) -> io::Result<()> {
    stream.set_nodelay(true).ok();
    let (address, port) = handshake(&mut stream, &cfg).await?;

    let (evt_tx, mut evt_rx) = mpsc::unbounded_channel();
    cmd_tx
        .send(ClientCommand::Open {
            stream_id,
            address,
            port,
            events: evt_tx,
        })
        .map_err(|_| io::Error::other("tunnel closed"))?;

    let credit = match evt_rx.recv().await {
        Some(StreamEvent::Opened {
            address,
            port,
            credit,
        }) => {
            write_reply(&mut stream, REPLY_SUCCESS, &address, port).await?;
            credit
        }
        Some(StreamEvent::OpenFailed { reply, reason }) => {
            let _ = write_reply_simple(&mut stream, reply).await;
            tracing::debug!("socks5 open failed: {reason}");
            return Ok(());
        }
        _ => return Ok(()),
    };

    relay(stream, stream_id, credit, cmd_tx, evt_rx).await
}

async fn handshake(stream: &mut TcpStream, cfg: &Socks5Config) -> io::Result<(Address, u16)> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != SOCKS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported SOCKS version",
        ));
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    stream.read_exact(&mut methods).await?;

    if cfg.user.is_some() {
        if !methods.contains(&AUTH_USERPASS) {
            stream
                .write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE])
                .await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "client does not support username/password auth",
            ));
        }
        stream.write_all(&[SOCKS_VERSION, AUTH_USERPASS]).await?;
        authenticate(stream, cfg).await?;
    } else {
        if !methods.contains(&AUTH_NONE) {
            stream
                .write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE])
                .await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "client requires authentication",
            ));
        }
        stream.write_all(&[SOCKS_VERSION, AUTH_NONE]).await?;
    }

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != SOCKS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported SOCKS version",
        ));
    }
    if req[1] != CMD_CONNECT {
        let _ = write_reply_simple(stream, REPLY_COMMAND_NOT_SUPPORTED).await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only CONNECT is supported",
        ));
    }

    let address = read_address(stream, req[3]).await?;
    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);
    Ok((address, port))
}

async fn authenticate(stream: &mut TcpStream, cfg: &Socks5Config) -> io::Result<()> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != AUTH_VERSION {
        stream.write_all(&[AUTH_VERSION, 1]).await?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported auth version",
        ));
    }
    let mut user = vec![0u8; hdr[1] as usize];
    stream.read_exact(&mut user).await?;
    let mut plen = [0u8; 1];
    stream.read_exact(&mut plen).await?;
    let mut pass = vec![0u8; plen[0] as usize];
    stream.read_exact(&mut pass).await?;

    let expected_user = cfg.user.as_deref().unwrap_or("").as_bytes();
    let expected_pass = cfg.pass.as_deref().unwrap_or("").as_bytes();
    let ok = user == expected_user && pass == expected_pass;
    stream.write_all(&[AUTH_VERSION, u8::from(!ok)]).await?;
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid SOCKS credentials",
        ))
    }
}

async fn read_address(stream: &mut TcpStream, atyp: u8) -> io::Result<Address> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            Ok(Address::V4(Ipv4Addr::from(b)))
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            Ok(Address::V6(Ipv6Addr::from(b)))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut b = vec![0u8; len[0] as usize];
            stream.read_exact(&mut b).await?;
            let name = String::from_utf8(b)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain"))?;
            Ok(Address::Domain(name))
        }
        _ => {
            let _ = write_reply_simple(stream, REPLY_ADDRESS_NOT_SUPPORTED).await;
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported address type",
            ))
        }
    }
}

async fn write_reply(
    stream: &mut TcpStream,
    reply: u8,
    address: &Address,
    port: u16,
) -> io::Result<()> {
    let mut out = Vec::with_capacity(4 + address.encoded_len() + 2);
    out.extend_from_slice(&[SOCKS_VERSION, reply, 0]);
    address.encode(&mut out);
    out.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&out).await
}

async fn write_reply_simple(stream: &mut TcpStream, reply: u8) -> io::Result<()> {
    write_reply(stream, reply, &Address::V4(Ipv4Addr::UNSPECIFIED), 0).await
}

async fn relay(
    stream: TcpStream,
    stream_id: u32,
    initial_credit: u32,
    cmd_tx: mpsc::UnboundedSender<ClientCommand>,
    evt_rx: mpsc::UnboundedReceiver<StreamEvent>,
) -> io::Result<()> {
    let close_tx = cmd_tx.clone();
    let result = relay_inner(stream, stream_id, initial_credit, cmd_tx, evt_rx).await;
    let _ = close_tx.send(ClientCommand::Close { stream_id });
    result
}

async fn relay_inner(
    mut stream: TcpStream,
    stream_id: u32,
    initial_credit: u32,
    cmd_tx: mpsc::UnboundedSender<ClientCommand>,
    mut evt_rx: mpsc::UnboundedReceiver<StreamEvent>,
) -> io::Result<()> {
    let mut credit = initial_credit;
    let mut buf = vec![0u8; 16 * 1024];
    let mut local_read_open = true;
    let mut local_write_open = true;

    loop {
        if !local_read_open && !local_write_open {
            break;
        }
        let read_len = (credit as usize).min(buf.len());
        tokio::select! {
            evt = evt_rx.recv() => {
                match evt {
                    Some(StreamEvent::Data(data)) => {
                        stream.write_all(&data).await?;
                        let _ = cmd_tx.send(ClientCommand::Consumed {
                            stream_id,
                            n: data.len() as u32,
                        });
                    }
                    Some(StreamEvent::Window(n)) => {
                        credit = credit.saturating_add(n);
                    }
                    Some(StreamEvent::Fin(flags)) => {
                        if flags & FIN_WRITE != 0 && local_write_open {
                            stream.shutdown().await.ok();
                            local_write_open = false;
                        }
                        if flags & FIN_READ != 0 {
                            local_read_open = false;
                        }
                    }
                    Some(StreamEvent::Reset(_)) | None => return Ok(()),
                    Some(StreamEvent::Opened { .. })
                    | Some(StreamEvent::OpenFailed { .. }) => {}
                }
            }
            res = stream.read(&mut buf[..read_len]), if local_read_open && credit > 0 => {
                let n = res?;
                if n == 0 {
                    local_read_open = false;
                    let _ = cmd_tx.send(ClientCommand::Fin {
                        stream_id,
                        flags: FIN_WRITE,
                    });
                } else {
                    credit -= n as u32;
                    let data = buf[..n].to_vec();
                    if cmd_tx
                        .send(ClientCommand::Data { stream_id, data })
                        .is_err()
                    {
                        return Ok(());
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn parse_bind(value: &str) -> io::Result<SocketAddr> {
    value
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SOCKS bind address"))
}
