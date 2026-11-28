use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

pub enum ClientTransport {
    Udp { sock: UdpSocket, server: SocketAddr },
    Tcp { stream: TcpStream, rx: Vec<u8> },
}

impl ClientTransport {
    pub async fn connect(server: SocketAddr, tcp: bool) -> io::Result<Self> {
        if tcp {
            let stream = TcpStream::connect(server).await?;
            stream.set_nodelay(true)?;
            Ok(Self::Tcp {
                stream,
                rx: Vec::new(),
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
                let len = wire.len() as u16;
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
            Self::Tcp { stream, rx } => loop {
                if rx.len() >= 2 {
                    let len = u16::from_be_bytes([rx[0], rx[1]]) as usize;
                    if len > buf.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "dns tcp message too large",
                        ));
                    }
                    if rx.len() >= 2 + len {
                        buf[..len].copy_from_slice(&rx[2..2 + len]);
                        rx.drain(..2 + len);
                        return Ok(len);
                    }
                }
                let mut tmp = [0u8; 8192];
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "dns tcp connection closed",
                    ));
                }
                rx.extend_from_slice(&tmp[..n]);
            },
        }
    }
}

pub struct RawUdp {
    sock: UdpSocket,
    server: SocketAddr,
    session: [u8; 4],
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

    pub async fn recv_frame(&self, out: &mut [u8]) -> std::io::Result<usize> {
        let mut buf = [0u8; 65535];
        let n = self.sock.recv(&mut buf).await?;
        let Some((session, frame)) = escape_proto::raw::decode(&buf[..n]) else {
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
