//! Sinkhole / ISP fake-answer rejection.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// True when the answer has at least one A/AAAA and every such address is unspecified.
pub fn is_sinkhole_only(ips: &[IpAddr]) -> bool {
    let addrs: Vec<_> = ips
        .iter()
        .copied()
        .filter(|ip| matches!(ip, IpAddr::V4(_) | IpAddr::V6(_)))
        .collect();
    if addrs.is_empty() {
        return false;
    }
    addrs.iter().all(|ip| match ip {
        IpAddr::V4(v) => *v == Ipv4Addr::UNSPECIFIED,
        IpAddr::V6(v) => *v == Ipv6Addr::UNSPECIFIED,
    })
}

pub fn usable_ips(ips: &[IpAddr]) -> Option<Vec<IpAddr>> {
    if is_sinkhole_only(ips) {
        None
    } else {
        let filtered: Vec<_> = ips
            .iter()
            .copied()
            .filter(|ip| match ip {
                IpAddr::V4(v) => *v != Ipv4Addr::UNSPECIFIED,
                IpAddr::V6(v) => *v != Ipv6Addr::UNSPECIFIED,
            })
            .collect();
        if filtered.is_empty() {
            None
        } else {
            Some(filtered)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_only() {
        assert!(is_sinkhole_only(&[IpAddr::V4(Ipv4Addr::UNSPECIFIED)]));
        assert!(!is_sinkhole_only(&[IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]));
        assert!(usable_ips(&[IpAddr::V4(Ipv4Addr::UNSPECIFIED)]).is_none());
    }
}
