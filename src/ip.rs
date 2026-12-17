use std::{
    io,
    net::{IpAddr, Ipv6Addr, UdpSocket},
    os::fd::AsRawFd,
};
use ureq::config::IpFamily;

pub fn private(ip: IpAddr) -> bool {
    ip.is_loopback()
        || match ip {
            IpAddr::V4(a) => a.is_private(),
            IpAddr::V6(a) => a.is_unique_local(),
        }
}

fn source(interface: &str) -> io::Result<IpAddr> {
    let socket = UdpSocket::bind("[::]:0")?;
    let set = |level, option, value: &[u8]| {
        #[allow(unsafe_code)]
        // SAFETY: socket and the byte slice remain live for the call, which copies optlen bytes.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                value.as_ptr().cast(),
                value.len() as _,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    set(
        libc::IPPROTO_IPV6,
        libc::IPV6_ADDR_PREFERENCES,
        &libc::IPV6_PREFER_SRC_PUBLIC.to_ne_bytes(),
    )?;
    if !interface.is_empty() {
        set(
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            interface.as_bytes(),
        )?
    }
    // UDP connect selects a route without sending a packet.
    socket.connect("[2606:4700:4700::1111]:53")?;
    Ok(socket.local_addr()?.ip())
}

pub fn local(interface: &str) -> Result<IpAddr, String> {
    let ip = source(interface)
        .map_err(|e| format!("no IPv6 route to the internet (is host networking on?): {e}"))?;
    if matches!(ip, IpAddr::V6(a) if a.segments()[0] >> 13 == 1) {
        Ok(ip)
    } else {
        Err(format!(
            "found only the non-public address {ip} (is host networking on?)"
        ))
    }
}

pub fn with_suffix(ip: IpAddr, suffix: Option<u64>) -> IpAddr {
    match (ip, suffix) {
        (IpAddr::V6(a), Some(id)) => {
            Ipv6Addr::from_bits((a.to_bits() & (u128::MAX << 64)) | id as u128).into()
        }
        _ => ip,
    }
}

pub fn trace(v6: bool) -> Result<IpAddr, String> {
    let family = if v6 {
        IpFamily::Ipv6Only
    } else {
        IpFamily::Ipv4Only
    };
    let mut response = crate::api::client(15, family)
        .get("https://one.one.one.one/cdn-cgi/trace")
        .call()
        .map_err(|e| format!("IP lookup: {}", crate::api::reason(&e)))?;
    if response.status() != 200 {
        return Err(format!(
            "IP lookup returned HTTP {}",
            response.status().as_u16()
        ));
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(4096)
        .read_to_string()
        .map_err(|_| "IP lookup: invalid response")?;
    parse_trace(&body, v6)
}

pub fn parse_trace(body: &str, v6: bool) -> Result<IpAddr, String> {
    let value = body
        .lines()
        .find_map(|s| s.strip_prefix("ip="))
        .ok_or("IP lookup returned no address")?;
    value
        .parse::<IpAddr>()
        .ok()
        .filter(|ip| {
            let a = ip.to_canonical();
            ip.is_ipv6() == v6
                && !private(a)
                && !a.is_unspecified()
                && !a.is_multicast()
                && match a {
                    IpAddr::V4(v) => !v.is_link_local() && !v.is_broadcast(),
                    IpAddr::V6(v) => !v.is_unicast_link_local(),
                }
        })
        .ok_or_else(|| "IP lookup returned an unusable address".into())
}
