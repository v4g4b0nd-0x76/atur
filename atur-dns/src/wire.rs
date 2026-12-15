//! Minimal DNS wire encode/decode for A/AAAA queries and answers.

use crate::error::DnsError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QCLASS_IN: u16 = 1;

/// Build a standard query packet for `name` / `qtype`.
pub fn build_query(name: &str, qtype: u16, txid: u16) -> Result<Vec<u8>, DnsError> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    encode_name(&mut out, name)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    Ok(out)
}

pub fn encode_name(out: &mut Vec<u8>, name: &str) -> Result<(), DnsError> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || name == "." {
        out.push(0);
        return Ok(());
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsError::Wire(format!("bad label in `{name}`")));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

pub fn parse_qname(packet: &[u8]) -> Result<String, DnsError> {
    if packet.len() < 12 {
        return Err(DnsError::Wire("packet too short".into()));
    }
    let (name, _) = read_name(packet, 12)?;
    Ok(name)
}

fn read_name(packet: &[u8], mut offset: usize) -> Result<(String, usize), DnsError> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end = offset;
    let mut hops = 0;
    loop {
        if offset >= packet.len() {
            return Err(DnsError::Wire("name overrun".into()));
        }
        let len = packet[offset];
        if len == 0 {
            if !jumped {
                end = offset + 1;
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if offset + 1 >= packet.len() {
                return Err(DnsError::Wire("bad pointer".into()));
            }
            let ptr = (((len as usize) & 0x3f) << 8) | packet[offset + 1] as usize;
            if !jumped {
                end = offset + 2;
            }
            offset = ptr;
            jumped = true;
            hops += 1;
            if hops > 16 {
                return Err(DnsError::Wire("pointer loop".into()));
            }
            continue;
        }
        if (len & 0xc0) != 0 {
            return Err(DnsError::Wire("invalid label".into()));
        }
        let start = offset + 1;
        let stop = start + len as usize;
        if stop > packet.len() {
            return Err(DnsError::Wire("label overrun".into()));
        }
        labels.push(
            std::str::from_utf8(&packet[start..stop])
                .map_err(|_| DnsError::Wire("non-utf8 label".into()))?
                .to_ascii_lowercase(),
        );
        offset = stop;
        if !jumped {
            end = offset;
        }
    }
    Ok((labels.join("."), end))
}

/// Extract A/AAAA addresses from a response; ignores other RRs.
pub fn parse_addresses(packet: &[u8]) -> Result<Vec<IpAddr>, DnsError> {
    if packet.len() < 12 {
        return Err(DnsError::Wire("packet too short".into()));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err(DnsError::Wire("not a response".into()));
    }
    let qd = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut offset = 12;
    for _ in 0..qd {
        let (_, end) = read_name(packet, offset)?;
        offset = end + 4;
        if offset > packet.len() {
            return Err(DnsError::Wire("question overrun".into()));
        }
    }
    let mut ips = Vec::new();
    for _ in 0..an {
        let (_, end) = read_name(packet, offset)?;
        if end + 10 > packet.len() {
            return Err(DnsError::Wire("answer header overrun".into()));
        }
        let rtype = u16::from_be_bytes([packet[end], packet[end + 1]]);
        let rdlen = u16::from_be_bytes([packet[end + 8], packet[end + 9]]) as usize;
        let data = end + 10;
        let next = data + rdlen;
        if next > packet.len() {
            return Err(DnsError::Wire("rdata overrun".into()));
        }
        match (rtype, rdlen) {
            (QTYPE_A, 4) => {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    packet[data],
                    packet[data + 1],
                    packet[data + 2],
                    packet[data + 3],
                )));
            }
            (QTYPE_AAAA, 16) => {
                let mut buf = [0u8; 16];
                buf.copy_from_slice(&packet[data..data + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(buf)));
            }
            _ => {}
        }
        offset = next;
    }
    Ok(ips)
}

/// Craft a synthetic A response for overrides.
pub fn craft_a_response(query: &[u8], ips: &[Ipv4Addr], ttl: u32) -> Result<Vec<u8>, DnsError> {
    if query.len() < 12 {
        return Err(DnsError::Wire("bad query".into()));
    }
    let (name, qend) = read_name(query, 12)?;
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&query[0..2]); // txid
    out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR RD RA
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(ips.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    encode_name(&mut out, &name)?;
    out.extend_from_slice(&query[qend..qend + 4.min(query.len().saturating_sub(qend))]);
    // Ensure QTYPE/QCLASS present
    if qend + 4 > query.len() {
        out.extend_from_slice(&QTYPE_A.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    }
    for ip in ips {
        out.extend_from_slice(&[0xc0, 0x0c]); // pointer to QNAME
        out.extend_from_slice(&QTYPE_A.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    Ok(out)
}

pub fn set_txid(packet: &mut [u8], txid: u16) {
    if packet.len() >= 2 {
        packet[0] = (txid >> 8) as u8;
        packet[1] = (txid & 0xff) as u8;
    }
}

pub fn txid(packet: &[u8]) -> u16 {
    if packet.len() < 2 {
        return 0;
    }
    u16::from_be_bytes([packet[0], packet[1]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_query_parse() {
        let q = build_query("Example.COM", QTYPE_A, 0x1234).unwrap();
        assert_eq!(parse_qname(&q).unwrap(), "example.com");
        assert_eq!(txid(&q), 0x1234);
    }
}
