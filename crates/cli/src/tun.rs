#![allow(unsafe_code)] // ioctl and raw fd handling for the TUN device

use std::io::{self, Read, Write};
use std::process::Command;

pub struct TunDevice {
    file: std::fs::File,
    name: String,
    #[cfg(target_os = "macos")]
    has_af_header: bool,
}

impl TunDevice {
    pub fn open(requested: Option<&str>) -> io::Result<Self> {
        #[cfg(target_os = "macos")]
        {
            Self::open_macos(requested)
        }
        #[cfg(target_os = "linux")]
        {
            Self::open_linux(requested)
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = requested;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported platform",
            ))
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(target_os = "macos")]
        {
            if self.has_af_header {
                let mut tmp = [0u8; 65539];
                let n = (&self.file).read(&mut tmp)?;
                if n < 4 {
                    return Ok(0);
                }
                let plen = n - 4;
                if plen > buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "packet too large",
                    ));
                }
                buf[..plen].copy_from_slice(&tmp[4..n]);
                return Ok(plen);
            }
        }
        (&self.file).read(buf)
    }

    pub fn write_packet(&self, packet: &[u8]) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            if self.has_af_header {
                let mut out = [0u8; 65539];
                out[..4].copy_from_slice(&2u32.to_be_bytes());
                out[4..4 + packet.len()].copy_from_slice(packet);
                (&self.file).write_all(&out[..4 + packet.len()])?;
                return Ok(());
            }
        }
        (&self.file).write_all(packet)
    }

    pub fn configure(&self, ip: &str, peer: &str, mtu: u16) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            let status = Command::new("ifconfig")
                .args([&self.name, "inet", ip, peer, "mtu", &mtu.to_string(), "up"])
                .status()?;
            if !status.success() {
                return Err(io::Error::other("ifconfig failed"));
            }
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            let status = Command::new("ip")
                .args(["addr", "add", ip, "peer", peer, "dev", &self.name])
                .status()?;
            if !status.success() {
                return Err(io::Error::other("ip addr add failed"));
            }
            let status = Command::new("ip")
                .args([
                    "link",
                    "set",
                    "dev",
                    &self.name,
                    "mtu",
                    &mtu.to_string(),
                    "up",
                ])
                .status()?;
            if !status.success() {
                return Err(io::Error::other("ip link set failed"));
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (ip, peer, mtu);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported platform",
            ))
        }
    }

    #[cfg(target_os = "macos")]
    fn open_macos(requested: Option<&str>) -> io::Result<Self> {
        use std::os::fd::{FromRawFd, RawFd};

        const PF_SYSTEM: libc::c_int = 32;
        const AF_SYSTEM: libc::c_int = 32;
        const SYSPROTO_CONTROL: libc::c_int = 2;
        const AF_SYS_CONTROL: u16 = 2;
        const UTUN_OPT_IFNAME: libc::c_int = 2;
        const CTLIOCGINFO: libc::c_ulong = 0xC064_4E03;

        #[repr(C)]
        struct CtlInfo {
            ctl_id: u32,
            ctl_name: [u8; 96],
        }

        #[repr(C)]
        struct SockaddrCtl {
            sc_len: u8,
            sc_family: u8,
            ss_sysaddr: u16,
            sc_id: u32,
            sc_unit: u32,
            sc_reserved: [u32; 5],
        }

        let units: Vec<u32> = match requested {
            Some(name) => {
                let n = name
                    .strip_prefix("utun")
                    .and_then(|n| n.parse::<u32>().ok())
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected utunN"))?;
                vec![n + 1]
            }
            None => (0..64).collect(),
        };

        let mut last_err = io::Error::other("no utun unit available");
        for unit in units {
            let fd: RawFd = unsafe { libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut info = CtlInfo {
                ctl_id: 0,
                ctl_name: [0u8; 96],
            };
            let ctl_name = b"com.apple.net.utun_control";
            info.ctl_name[..ctl_name.len()].copy_from_slice(ctl_name);
            if unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut info) } < 0 {
                last_err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                continue;
            }
            let addr = SockaddrCtl {
                sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
                sc_family: AF_SYSTEM as u8,
                ss_sysaddr: AF_SYS_CONTROL,
                sc_id: info.ctl_id,
                sc_unit: unit,
                sc_reserved: [0; 5],
            };
            let rc = unsafe {
                libc::connect(
                    fd,
                    &addr as *const SockaddrCtl as *const libc::sockaddr,
                    std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                last_err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                continue;
            }
            let mut name = [0u8; 64];
            let mut len = name.len() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    SYSPROTO_CONTROL,
                    UTUN_OPT_IFNAME,
                    name.as_mut_ptr() as *mut libc::c_void,
                    &mut len,
                )
            };
            if rc < 0 {
                last_err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                continue;
            }
            let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            let name = String::from_utf8_lossy(&name[..end]).to_string();
            let file = unsafe { std::fs::File::from_raw_fd(fd) };
            return Ok(Self {
                file,
                name,
                has_af_header: true,
            });
        }
        Err(last_err)
    }

    #[cfg(target_os = "linux")]
    fn open_linux(requested: Option<&str>) -> io::Result<Self> {
        use std::os::fd::AsRawFd;

        // ioctl takes an unsigned long request on glibc but an int on musl.
        const TUNSETIFF: libc::Ioctl = 0x4004_54CA;
        const IFF_TUN: libc::c_short = 0x0001;
        const IFF_NO_PI: libc::c_short = 0x1000;

        #[repr(C)]
        struct IfReq {
            ifr_name: [u8; 16],
            ifr_flags: libc::c_short,
            pad: [u8; 22],
        }

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        let names: Vec<String> = match requested {
            Some(name) => vec![name.to_string()],
            None => (0..16).map(|i| format!("tun{i}")).collect(),
        };
        let mut last_err = io::Error::other("no tun interface available");
        for name in names {
            let bytes = name.as_bytes();
            if bytes.len() >= 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "tun name too long",
                ));
            }
            let mut req = IfReq {
                ifr_name: [0; 16],
                ifr_flags: IFF_TUN | IFF_NO_PI,
                pad: [0; 22],
            };
            req.ifr_name[..bytes.len()].copy_from_slice(bytes);
            let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &mut req) };
            if rc < 0 {
                last_err = io::Error::last_os_error();
                continue;
            }
            let end = req.ifr_name.iter().position(|&b| b == 0).unwrap_or(16);
            let name = String::from_utf8_lossy(&req.ifr_name[..end]).to_string();
            return Ok(Self { file, name });
        }
        Err(last_err)
    }
}
