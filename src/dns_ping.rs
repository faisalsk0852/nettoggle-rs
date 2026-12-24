//! Lightweight UDP/53 DNS query latency tester using only the Rust standard library.
//!
//! Sends a minimal RFC 1035 `A` query for `example.com` and measures real round-trip
//! response time so results work even when resolvers block or rate-limit ICMP ping.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::traits::DnsConfig;

/// Default UDP query timeout when measuring DNS server latency.
pub const DEFAULT_DNS_PING_TIMEOUT: Duration = Duration::from_millis(1_500);
/// Fixed transaction ID used in the minimal DNS query packet (`"NT"`).
const QUERY_TXID: u16 = 0x4E54;

/// Result of testing one DNS profile against its configured server addresses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LatencyResult {
    /// Measured DNS round-trip latency in milliseconds (`None` if every server timed out/failed).
    pub latency_ms: Option<u32>,
    /// Server address that answered fastest, if any.
    pub server: Option<IpAddr>,
    /// Human-readable status detail for logging or error display.
    pub detail: String,
}

/// Builds a minimal RFC 1035 DNS wire-format query for `example.com` (`IN A`).
pub fn build_dns_query(txid: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(29);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // Flags: RD=1 (recursion desired)
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    pkt.extend_from_slice(&[0x00, 0x00]); // ANCOUNT = 0
    pkt.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
    pkt.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0
    // QNAME: example.com
    pkt.push(7);
    pkt.extend_from_slice(b"example");
    pkt.push(3);
    pkt.extend_from_slice(b"com");
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01]); // QTYPE = A
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN
    pkt
}

/// Validates that `response` is a DNS reply matching `expected_txid`.
pub fn is_matching_dns_response(response: &[u8], expected_txid: u16) -> bool {
    let Some([hi, lo, flags_hi, ..]) = response.get(..3).and_then(|s| match s {
        [a, b, c] => Some([*a, *b, *c]),
        _ => None,
    }) else {
        return false;
    };
    response.len() >= 12 && u16::from_be_bytes([hi, lo]) == expected_txid && (flags_hi & 0x80) != 0
}

/// Measures DNS query RTT against a single IPv4 or IPv6 resolver on UDP port 53.
pub fn ping_dns_server(server: IpAddr, timeout: Duration) -> Result<u32, String> {
    ping_dns_endpoint(SocketAddr::new(server, 53), timeout)
}

/// Measures DNS query RTT against an explicit socket endpoint (used directly by unit tests).
pub fn ping_dns_endpoint(target: SocketAddr, timeout: Duration) -> Result<u32, String> {
    let bind_addr: SocketAddr = match target {
        SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let socket =
        UdpSocket::bind(bind_addr).map_err(|err| format!("failed to bind UDP socket: {err}"))?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|err| format!("failed to set read timeout: {err}"))?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|err| format!("failed to set write timeout: {err}"))?;

    let query = build_dns_query(QUERY_TXID);
    let started = Instant::now();
    socket
        .send_to(&query, target)
        .map_err(|err| format!("send to {target} failed: {err}"))?;

    let mut recv_buf = [0u8; 512];
    let (len, _) = socket
        .recv_from(&mut recv_buf)
        .map_err(|err| format!("timeout/error from {target}: {err}"))?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    let reply = recv_buf.get(..len).unwrap_or(&[]);
    if !is_matching_dns_response(reply, QUERY_TXID) {
        return Err(format!("invalid DNS response from {target}"));
    }
    Ok(elapsed_ms.round().max(1.0) as u32)
}

/// Tests every server in a [`DnsConfig`] and returns the fastest responding RTT.
pub fn test_profile_latency(config: &DnsConfig, timeout: Duration) -> LatencyResult {
    let DnsConfig::Static { ipv4, ipv6 } = config else {
        return LatencyResult {
            latency_ms: None,
            server: None,
            detail: "DHCP profile uses router-assigned DNS servers".to_owned(),
        };
    };

    let mut servers: Vec<IpAddr> = ipv4.iter().copied().map(IpAddr::V4).collect();
    servers.extend(ipv6.iter().copied().map(IpAddr::V6));

    let mut best: Option<(u32, IpAddr)> = None;
    let mut last_error = String::from("no servers configured");

    for server in servers {
        match ping_dns_server(server, timeout) {
            Ok(ms) => {
                if best.is_none_or(|(best_ms, _)| ms < best_ms) {
                    best = Some((ms, server));
                }
            }
            Err(err) => {
                last_error = err;
            }
        }
    }

    match best {
        Some((ms, server)) => LatencyResult {
            latency_ms: Some(ms),
            server: Some(server),
            detail: format!("{ms} ms via {server}"),
        },
        None => LatencyResult {
            latency_ms: None,
            server: None,
            detail: last_error,
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn query_wire_format_and_response_matcher_work() {
        let query = build_dns_query(QUERY_TXID);
        assert_eq!(query.len(), 29);
        assert!(!is_matching_dns_response(&query, QUERY_TXID));

        let mut reply = query.clone();
        if let Some(flags_hi) = reply.get_mut(2) {
            *flags_hi |= 0x80; // QR = 1 response bit
        }
        assert!(is_matching_dns_response(&reply, QUERY_TXID));
        assert!(!is_matching_dns_response(&reply, 0x1234));
    }

    #[test]
    fn ping_dns_endpoint_measures_loopback_udp_reply() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let handle = thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = server.recv_from(&mut buf).unwrap();
            let mut resp = buf.get(..len).unwrap().to_vec();
            if let Some(flags_hi) = resp.get_mut(2) {
                *flags_hi |= 0x80;
            }
            server.send_to(&resp, peer).unwrap();
        });

        let rtt = ping_dns_endpoint(addr, Duration::from_secs(1)).unwrap();
        assert!(rtt >= 1);
        handle.join().unwrap();
    }
}
