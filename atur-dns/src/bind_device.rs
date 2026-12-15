//! Bind DNS HTTP client sockets to a named interface.
//!
//! Linux: `SO_BINDTODEVICE`. Darwin: `IP_BOUND_IF` / `IPV6_BOUND_IF`.
//! Also resolves an interface IPv4 for `reqwest` `local_address` binding.

use crate::error::DnsError;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::fd::AsRawFd;

/// Primary IPv4 (else IPv6) address of `iface`, if any.
pub fn iface_local_addr(iface: &str) -> Result<IpAddr, DnsError> {
    #[cfg(unix)]
    {
        iface_local_addr_unix(iface)
    }
    #[cfg(not(unix))]
    {
        let _ = iface;
        Err(DnsError::config(
            "bind_iface is only supported on Unix (Linux / macOS)",
        ))
    }
}

#[cfg(unix)]
fn iface_local_addr_unix(iface: &str) -> Result<IpAddr, DnsError> {
    use std::ffi::CStr;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr;

    let mut ifap: *mut libc::ifaddrs = ptr::null_mut();
    let rc = unsafe { libc::getifaddrs(&mut ifap) };
    if rc != 0 {
        return Err(DnsError::io(format!(
            "getifaddrs failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut v4: Option<IpAddr> = None;
    let mut v6: Option<IpAddr> = None;
    let mut cur = ifap;
    while !cur.is_null() {
        let entry = unsafe { &*cur };
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }.to_string_lossy();
        if name == iface {
            if let Some(addr) = unsafe { entry.ifa_addr.as_ref() } {
                match addr.sa_family as i32 {
                    libc::AF_INET => {
                        let sin = unsafe { &*(addr as *const _ as *const libc::sockaddr_in) };
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        if !ip.is_unspecified() {
                            v4 = Some(IpAddr::V4(ip));
                        }
                    }
                    libc::AF_INET6 => {
                        let sin6 = unsafe { &*(addr as *const _ as *const libc::sockaddr_in6) };
                        let octets = sin6.sin6_addr.s6_addr;
                        let ip = Ipv6Addr::from(octets);
                        if !ip.is_unspecified() && !ip.is_loopback() {
                            v6 = Some(IpAddr::V6(ip));
                        }
                    }
                    _ => {}
                }
            }
        }
        cur = entry.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifap) };
    v4.or(v6)
        .ok_or_else(|| DnsError::config(format!("no address on interface `{iface}`")))
}

/// Apply OS-specific bind-to-device on an already-created socket fd.
pub fn apply_bind_iface(fd: std::os::fd::RawFd, iface: &str, is_v4: bool) -> Result<(), DnsError> {
    #[cfg(target_os = "linux")]
    {
        let _ = is_v4;
        apply_linux(fd, iface)
    }
    #[cfg(target_os = "macos")]
    {
        apply_macos(fd, iface, is_v4)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (fd, iface, is_v4);
        Err(DnsError::config(
            "bind_iface socket option unsupported on this OS",
        ))
    }
}

#[cfg(target_os = "linux")]
fn apply_linux(fd: std::os::fd::RawFd, iface: &str) -> Result<(), DnsError> {
    let name = std::ffi::CString::new(iface)
        .map_err(|_| DnsError::config(format!("interface `{iface}` contains NUL")))?;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(DnsError::io(format!(
            "SO_BINDTODEVICE `{iface}`: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn apply_macos(fd: std::os::fd::RawFd, iface: &str, is_v4: bool) -> Result<(), DnsError> {
    let cname = std::ffi::CString::new(iface)
        .map_err(|_| DnsError::config(format!("interface `{iface}` contains NUL")))?;
    let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if ifindex == 0 {
        return Err(DnsError::io(format!(
            "if_nametoindex `{iface}`: {}",
            std::io::Error::last_os_error()
        )));
    }
    let idx = ifindex as libc::c_uint;
    let (level, opt) = if is_v4 {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (&idx as *const libc::c_uint).cast(),
            std::mem::size_of_val(&idx) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(DnsError::io(format!(
            "IP_BOUND_IF `{iface}`: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Create a TCP socket bound to `iface` (device + optional local IP).
pub fn tcp_socket_bound(iface: &str, is_v4: bool) -> Result<socket2::Socket, DnsError> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = if is_v4 { Domain::IPV4 } else { Domain::IPV6 };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| DnsError::io(e.to_string()))?;
    socket
        .set_nonblocking(true)
        .map_err(|e| DnsError::io(e.to_string()))?;
    apply_bind_iface(socket.as_raw_fd(), iface, is_v4)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_has_addr() {
        let name = if cfg!(target_os = "macos") { "lo0" } else { "lo" };
        let ip = iface_local_addr(name).expect("loopback");
        assert!(ip.is_loopback());
    }
}
