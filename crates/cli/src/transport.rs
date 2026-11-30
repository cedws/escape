use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

pub enum ClientTransport {
    Udp {
        sock: UdpSocket,
        server: SocketAddr,
    },
    Tcp {
        stream: TcpStream,
        rx: Vec<u8>,
        rx_pos: usize,
    },
}

impl ClientTransport {
    pub async fn connect(server: SocketAddr, tcp: bool) -> io::Result<Self> {
        if tcp {
            let stream = TcpStream::connect(server).await?;
            stream.set_nodelay(true)?;
            Ok(Self::Tcp {
                stream,
                rx: Vec::with_capacity(8192),
                rx_pos: 0,
            })
        } else {
            let bind = if server.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let sock = UdpSocket::bind(bind).await?;
            sock.connect(server).await?;
            Ok(Self::Udp { sock, server })
        }
    }

    pub fn is_tcp(&self) -> bool {
        matches!(self, Self::Tcp { .. })
    }

    pub fn server(&self) -> Option<SocketAddr> {
        match self {
            Self::Udp { server, .. } => Some(*server),
            Self::Tcp { .. } => None,
        }
    }

    pub async fn send(&mut self, wire: &[u8]) -> io::Result<()> {
        match self {
            Self::Udp { sock, .. } => {
                sock.send(wire).await?;
                Ok(())
            }
            Self::Tcp { stream, .. } => {
                let len = u16::try_from(wire.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "dns tcp message too large")
                })?;
                let mut framed = Vec::with_capacity(2 + wire.len());
                framed.extend_from_slice(&len.to_be_bytes());
                framed.extend_from_slice(wire);
                stream.write_all(&framed).await
            }
        }
    }

    pub async fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Udp { sock, .. } => sock.recv(buf).await,
            Self::Tcp { stream, rx, rx_pos } => loop {
                let avail = &rx[*rx_pos..];
                if avail.len() >= 2 {
                    let len = u16::from_be_bytes([avail[0], avail[1]]) as usize;
                    if len > buf.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "dns tcp message too large",
                        ));
                    }
                    if avail.len() >= 2 + len {
                        buf[..len].copy_from_slice(&avail[2..2 + len]);
                        *rx_pos += 2 + len;
                        if *rx_pos >= rx.len() {
                            rx.clear();
                            *rx_pos = 0;
                        } else if *rx_pos >= 8192 && *rx_pos * 2 >= rx.len() {
                            rx.drain(..*rx_pos);
                            *rx_pos = 0;
                        }
                        return Ok(len);
                    }
                }
                if *rx_pos > 0 && rx.len() == rx.capacity() {
                    rx.drain(..*rx_pos);
                    *rx_pos = 0;
                }
                let n = stream.read_buf(rx).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "dns tcp connection closed",
                    ));
                }
            },
        }
    }
}

pub struct RawUdp {
    sock: UdpSocket,
    server: SocketAddr,
    session: [u8; 4],
    rx_buf: Vec<u8>,
}

impl RawUdp {
    pub async fn connect(server: SocketAddr, session: [u8; 4]) -> std::io::Result<Self> {
        let bind = if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let sock = UdpSocket::bind(bind).await?;
        sock.connect(server).await?;
        Ok(Self {
            sock,
            server,
            session,
            rx_buf: vec![0u8; 65535],
        })
    }

    pub fn server(&self) -> SocketAddr {
        self.server
    }

    pub async fn send_frame(&self, frame: &[u8]) -> std::io::Result<()> {
        let packet = escape_proto::raw::encode(&self.session, frame);
        self.sock.send(&packet).await?;
        Ok(())
    }

    pub async fn recv_frame(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let n = self.sock.recv(&mut self.rx_buf).await?;
        let Some((session, frame)) = escape_proto::raw::decode(&self.rx_buf[..n]) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "not a raw tunnel packet",
            ));
        };
        if session != self.session {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "raw tunnel session mismatch",
            ));
        }
        if frame.len() > out.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "raw tunnel frame too large",
            ));
        }
        out[..frame.len()].copy_from_slice(frame);
        Ok(frame.len())
    }
}
