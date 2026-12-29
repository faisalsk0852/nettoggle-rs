//! Lightweight UDP/53 DNS query latency tester and bootstrap reachability probe.
//!
//! Uses only the Rust standard library to send minimal RFC 1035 `A` queries for
//! `example.com` with per-query random transaction IDs, strict sender IP/port matching,
//! echoed question-section verification, and bounded retries (max 2 retries).

use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::traits::DnsConfig;

/// Default UDP query timeout per attempt when measuring DNS server latency.
pub const DEFAULT_DNS_PING_TIMEOUT: Duration = Duration::from_millis(1_500);
/// Default TCP port 443 connect timeout during DoH bootstrap pre-flight checks.
pub const DEFAULT_BOOTSTRAP_TIMEOUT: Duration = Duration::from_millis(1_200);
/// Maximum retries after an initial timeout/transient send failure (3 attempts total).
pub const MAX_DNS_PING_RETRIES: usize = 2;
/// Expected wire-format question section for `example.com` (`IN A`).
const EXPECTED_QUESTION_SECTION: &[u8] = &[
    7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
];

static TXID_COUNTER: AtomicU64 = AtomicU64::new(1);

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

/// Outcome of the pre-flight reachability probe run before applying `Strict` DoH.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootstrapOutcome {
    /// Plain UDP/53 responded directly on the target resolver IP.
    DirectDnsReachable,
    /// UDP/53 did not answer, but TCP/443 connected (typical on DoH-only networks).
    HttpsPortReachableOnly,
    /// Neither UDP/53 nor TCP/443 responded on any target resolver IP.
    Unreachable,
}

/// Generates a pseudo-random 16-bit DNS transaction ID without external crates.
pub fn generate_txid() -> u16 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let seq = TXID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let stack_hint = (&seq as *const u64 as usize) as u64;
    // SplitMix64 avalanche mixing.
    let mut z = nanos
        .wrapping_add(seq.wrapping_mul(0x9e37_79b9_7f4a_7c15))
        .wrapping_add(stack_hint);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    let id = (z ^ (z >> 16)) as u16;
    if id == 0 { 1 } else { id }
}

/// Builds a minimal RFC 1035 DNS wire-format query for `example.com` (`IN A`).
pub fn build_dns_query(txid: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(12 + EXPECTED_QUESTION_SECTION.len());
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // Flags: RD=1 (recursion desired)
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    pkt.extend_from_slice(&[0x00, 0x00]); // ANCOUNT = 0
    pkt.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
    pkt.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0
    pkt.extend_from_slice(EXPECTED_QUESTION_SECTION);
    pkt
}

/// Validates that `response` is a genuine reply to our `example.com IN A` query:
/// matching `txid`, `QR = 1`, `QDCOUNT >= 1`, and echoed question section.
pub fn is_matching_dns_response(response: &[u8], expected_txid: u16) -> bool {
    let min_len = 12 + EXPECTED_QUESTION_SECTION.len();
    if response.len() < min_len {
        return false;
    }
    let Some(header) = response.get(..6) else {
        return false;
    };
    let (Some(&id_hi), Some(&id_lo), Some(&flags_hi), Some(&qd_hi), Some(&qd_lo)) = (
        header.first(),
        header.get(1),
        header.get(2),
        header.get(4),
        header.get(5),
    ) else {
        return false;
    };
    if u16::from_be_bytes([id_hi, id_lo]) != expected_txid {
        return false;
    }
    if (flags_hi & 0x80) == 0 {
        return false;
    }
    if u16::from_be_bytes([qd_hi, qd_lo]) < 1 {
        return false;
    }
    let Some(question) = response.get(12..min_len) else {
        return false;
    };
    // Compare DNS labels case-insensitively (RFC 1035 section 2.3.3).
    question
        .iter()
        .zip(EXPECTED_QUESTION_SECTION.iter())
        .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// Measures DNS query RTT against a single IPv4 or IPv6 resolver on UDP port 53.
pub fn ping_dns_server(server: IpAddr, timeout: Duration) -> Result<u32, String> {
    ping_dns_endpoint(SocketAddr::new(server, 53), timeout)
}

/// Measures DNS query RTT against an explicit socket endpoint with up to
/// [`MAX_DNS_PING_RETRIES`] retries on timeout or transient error.
pub fn ping_dns_endpoint(target: SocketAddr, timeout: Duration) -> Result<u32, String> {
    ping_dns_endpoint_with_retries(target, timeout, MAX_DNS_PING_RETRIES)
}

/// Measures DNS query RTT against `target` with explicit retry count.
pub fn ping_dns_endpoint_with_retries(
    target: SocketAddr,
    timeout: Duration,
    max_retries: usize,
) -> Result<u32, String> {
    let mut last_err = String::from("no DNS query attempt made");
    for attempt in 0..=max_retries {
        let txid = generate_txid();
        match single_dns_ping_attempt(target, timeout, txid) {
            Ok(ms) => return Ok(ms),
            Err(err) => {
                tracing::debug!(
                    target = %target,
                    attempt = attempt + 1,
                    max_attempts = max_retries + 1,
                    error = %err,
                    "DNS ping attempt failed"
                );
                last_err = err;
            }
        }
    }
    Err(last_err)
}

fn single_dns_ping_attempt(
    target: SocketAddr,
    timeout: Duration,
    txid: u16,
) -> Result<u32, String> {
    let bind_addr: SocketAddr = match target {
        SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let socket =
        UdpSocket::bind(bind_addr).map_err(|err| format!("failed to bind UDP socket: {err}"))?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|err| format!("failed to set write timeout: {err}"))?;

    let query = build_dns_query(txid);
    let started = Instant::now();
    let deadline = started + timeout;
    socket
        .send_to(&query, target)
        .map_err(|err| format!("send to {target} failed: {err}"))?;

    let mut recv_buf = [0u8; 512];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "timeout waiting for valid DNS response from {target}"
            ));
        }
        socket
            .set_read_timeout(Some(remaining))
            .map_err(|err| format!("failed to set read timeout: {err}"))?;
        let (len, from) = socket
            .recv_from(&mut recv_buf)
            .map_err(|err| format!("timeout/error from {target}: {err}"))?;

        // Ignore spoofed or stray packets from unexpected IP or port.
        if from.ip() != target.ip() || from.port() != target.port() {
            tracing::debug!(
                expected = %target,
                actual = %from,
                "discarded DNS reply from unexpected source endpoint"
            );
            continue;
        }
        let reply = recv_buf.get(..len).unwrap_or(&[]);
        if !is_matching_dns_response(reply, txid) {
            tracing::debug!(
                target = %target,
                txid,
                len,
                "discarded DNS reply with mismatched TXID or question section"
            );
            continue;
        }
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        return Ok(elapsed_ms.round().max(1.0) as u32);
    }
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

/// Pure classifier combining UDP/53 and TCP/443 reachability outcomes.
pub const fn classify_bootstrap_result(udp_ok: bool, tcp443_ok: bool) -> BootstrapOutcome {
    if udp_ok {
        BootstrapOutcome::DirectDnsReachable
    } else if tcp443_ok {
        BootstrapOutcome::HttpsPortReachableOnly
    } else {
        BootstrapOutcome::Unreachable
    }
}

/// Checks whether at least one target resolver IP answers UDP/53 or accepts TCP/443
/// before switching an adapter to `Strict` DoH.
pub fn preflight_bootstrap_check(servers: &[IpAddr], timeout: Duration) -> BootstrapOutcome {
    let mut udp_ok = false;
    for &server in servers {
        if ping_dns_endpoint_with_retries(SocketAddr::new(server, 53), timeout, 0).is_ok() {
            udp_ok = true;
            break;
        }
    }
    if udp_ok {
        return classify_bootstrap_result(true, false);
    }

    let mut tcp443_ok = false;
    for &server in servers {
        if TcpStream::connect_timeout(&SocketAddr::new(server, 443), timeout).is_ok() {
            tcp443_ok = true;
            break;
        }
    }
    classify_bootstrap_result(udp_ok, tcp443_ok)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::thread;

    fn make_valid_reply(query: &[u8]) -> Vec<u8> {
        let mut resp = query.to_vec();
        if let Some(flags_hi) = resp.get_mut(2) {
            *flags_hi |= 0x80; // QR = 1 response bit
        }
        resp
    }

    #[test]
    fn query_wire_format_and_strict_response_matcher_work() {
        let txid = 0xBEEF;
        let query = build_dns_query(txid);
        assert_eq!(query.len(), 29);
        assert!(!is_matching_dns_response(&query, txid));

        let reply = make_valid_reply(&query);
        assert!(is_matching_dns_response(&reply, txid));
        assert!(!is_matching_dns_response(&reply, 0x1234));

        // Zero QDCOUNT rejected.
        let mut no_qd = reply.clone();
        no_qd[5] = 0;
        assert!(!is_matching_dns_response(&no_qd, txid));

        // Tampered question section rejected.
        let mut tampered = reply;
        tampered[13] = b'z';
        assert!(!is_matching_dns_response(&tampered, txid));
    }

    #[test]
    fn generate_txid_is_nonzero_and_varies() {
        let samples: Vec<u16> = (0..16).map(|_| generate_txid()).collect();
        assert!(samples.iter().all(|&id| id != 0));
        assert!(samples.iter().any(|&id| id != samples[0]));
    }

    #[test]
    fn ping_discards_spoofed_source_and_bad_txid_then_accepts_real_reply() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let spoofer = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let handle = thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, peer) = server.recv_from(&mut buf).unwrap();
            let query = buf.get(..len).unwrap();

            // 1. Spoofed packet from wrong source port.
            let spoof_reply = make_valid_reply(query);
            spoofer.send_to(&spoof_reply, peer).unwrap();

            // 2. Packet from right server with wrong TXID.
            let mut bad_txid = make_valid_reply(query);
            bad_txid[0] ^= 0xFF;
            server.send_to(&bad_txid, peer).unwrap();

            // 3. Genuine reply.
            server.send_to(&spoof_reply, peer).unwrap();
        });

        let rtt = ping_dns_endpoint_with_retries(addr, Duration::from_secs(1), 0).unwrap();
        assert!(rtt >= 1);
        handle.join().unwrap();
    }

    #[test]
    fn ping_retries_bounded_and_succeeds_on_second_attempt() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let handle = thread::spawn(move || {
            let mut buf = [0u8; 512];
            // Drop the first query silently.
            let _ = server.recv_from(&mut buf).unwrap();
            // Answer the second query.
            let (len, peer) = server.recv_from(&mut buf).unwrap();
            let reply = make_valid_reply(buf.get(..len).unwrap());
            server.send_to(&reply, peer).unwrap();
        });

        let rtt = ping_dns_endpoint_with_retries(addr, Duration::from_millis(200), 2).unwrap();
        assert!(rtt >= 1);
        handle.join().unwrap();
    }

    #[test]
    fn bootstrap_classifier_covers_all_combinations() {
        assert_eq!(
            classify_bootstrap_result(true, false),
            BootstrapOutcome::DirectDnsReachable
        );
        assert_eq!(
            classify_bootstrap_result(false, true),
            BootstrapOutcome::HttpsPortReachableOnly
        );
        assert_eq!(
            classify_bootstrap_result(false, false),
            BootstrapOutcome::Unreachable
        );
    }
}
