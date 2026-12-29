//! Opt-in local loopback stub proxy scaffolding for **DoQ** and **DoH3**.
//!
//! Gated behind the `encrypted-proxy` Cargo feature (disabled by default) so the standard
//! release binary remains under 2 MB with zero extra runtime dependencies.
//!
//! Provides validated proxy configuration, port-53 conflict detection (e.g., ICS
//! `SharedAccess` or local DNS services), the [`EncryptedUpstream`] transport trait for
//! plugging in a QUIC/HTTP3 client (`quinn` / `h3`), and [`LocalDnsProxyGuard`] with
//! guaranteed snapshot rollback on shutdown or drop.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use thiserror::Error;

use crate::config::is_valid_dot_host;
use crate::snapshot::{Snapshot, restore_dns_snapshot};
use crate::traits::NetworkBackend;

/// Upstream encrypted transport protocol supported by the local proxy interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyProtocol {
    /// DNS over QUIC (RFC 9250, default port 853).
    DoQ,
    /// DNS over HTTP/3 (RFC 9114 / RFC 8484 over QUIC, default port 443).
    DoH3,
}

impl ProxyProtocol {
    /// Returns the default upstream port for this protocol.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::DoQ => 853,
            Self::DoH3 => 443,
        }
    }

    /// Returns a concise display label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::DoQ => "DoQ",
            Self::DoH3 => "DoH3",
        }
    }
}

/// Configuration for the optional loopback stub DNS listener.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyConfig {
    /// Loopback UDP socket address (e.g. `127.0.0.1:53` or `127.0.0.1:5354`).
    pub listen_addr: SocketAddr,
    /// Upstream resolver hostname (e.g. `dns.adguard-dns.com`).
    pub upstream_host: String,
    /// Upstream port (usually `853` for DoQ or `443` for DoH3).
    pub upstream_port: u16,
    /// Upstream encrypted protocol.
    pub protocol: ProxyProtocol,
}

/// Errors produced when validating or starting the optional local DNS proxy.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// Invalid listen address, upstream hostname, or port.
    #[error("Invalid proxy configuration ({field}): {detail}")]
    InvalidConfig {
        /// Config field that failed validation.
        field: &'static str,
        /// Actionable explanation.
        detail: String,
    },
    /// Target UDP listen port is already bound (commonly ICS `SharedAccess` on port 53).
    #[error(
        "Port {port} on {addr} is already in use ({detail}). Stop ICS/SharedAccess or choose an alternate loopback port."
    )]
    PortConflict {
        /// Conflicting socket address.
        addr: SocketAddr,
        /// Conflicting port number.
        port: u16,
        /// Underlying OS bind error detail.
        detail: String,
    },
    /// Underlying socket or thread error.
    #[error("Proxy I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validates that `config` binds strictly to loopback and targets a valid upstream host.
pub fn validate_proxy_config(config: &ProxyConfig) -> Result<(), ProxyError> {
    if !config.listen_addr.ip().is_loopback() {
        return Err(ProxyError::InvalidConfig {
            field: "listen_addr",
            detail: format!(
                "refusing non-loopback bind `{}`; use 127.0.0.1 or [::1]",
                config.listen_addr
            ),
        });
    }
    if config.listen_addr.port() == 0 {
        return Err(ProxyError::InvalidConfig {
            field: "listen_addr",
            detail: "listen port must be non-zero (e.g. 53 or 5354)".to_owned(),
        });
    }
    if !is_valid_dot_host(&config.upstream_host) {
        return Err(ProxyError::InvalidConfig {
            field: "upstream_host",
            detail: format!("invalid upstream hostname `{}`", config.upstream_host),
        });
    }
    if config.upstream_port == 0 {
        return Err(ProxyError::InvalidConfig {
            field: "upstream_port",
            detail: "upstream port must be between 1 and 65535".to_owned(),
        });
    }
    Ok(())
}

/// Checks whether `addr` can be bound without conflicting with ICS `SharedAccess` or local DNS.
pub fn check_port_available(addr: SocketAddr) -> Result<(), ProxyError> {
    match UdpSocket::bind(addr) {
        Ok(sock) => {
            drop(sock);
            Ok(())
        }
        Err(err) => Err(ProxyError::PortConflict {
            addr,
            port: addr.port(),
            detail: err.to_string(),
        }),
    }
}

/// Transport seam for plugging a real DoQ / DoH3 client (e.g. `quinn` + `h3`) into the stub loop.
pub trait EncryptedUpstream: Send + Sync + 'static {
    /// Forwards a raw RFC 1035 DNS wire query and returns the upstream wire response.
    fn exchange(&self, query: &[u8]) -> Result<Vec<u8>, String>;
}

/// Running loopback stub proxy that stops cleanly and restores DNS state on drop.
pub struct LocalDnsProxyGuard {
    listen_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    rollback: Option<(Arc<dyn NetworkBackend>, Snapshot)>,
}

impl LocalDnsProxyGuard {
    /// Starts a loopback UDP stub proxy forwarding wire queries to `upstream`.
    ///
    /// When `rollback` is supplied, the guard automatically calls `restore_dns_snapshot`
    /// when stopped or dropped so the host is never left pointing at a dead loopback port.
    pub fn start(
        config: ProxyConfig,
        upstream: Arc<dyn EncryptedUpstream>,
        rollback: Option<(Arc<dyn NetworkBackend>, Snapshot)>,
    ) -> Result<Self, ProxyError> {
        validate_proxy_config(&config)?;
        let socket =
            UdpSocket::bind(config.listen_addr).map_err(|err| ProxyError::PortConflict {
                addr: config.listen_addr,
                port: config.listen_addr.port(),
                detail: err.to_string(),
            })?;
        socket.set_read_timeout(Some(Duration::from_millis(150)))?;
        let listen_addr = socket.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let worker = thread::Builder::new()
            .name("nettoggle-dns-proxy".to_owned())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop_flag.load(Ordering::Acquire) {
                    let (len, peer) = match socket.recv_from(&mut buf) {
                        Ok(pair) => pair,
                        Err(err)
                            if err.kind() == std::io::ErrorKind::WouldBlock
                                || err.kind() == std::io::ErrorKind::TimedOut =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    };
                    let Some(query) = buf.get(..len) else {
                        continue;
                    };
                    match upstream.exchange(query) {
                        Ok(resp) => {
                            let _ = socket.send_to(&resp, peer);
                        }
                        Err(err) => {
                            tracing::debug!(error = %err, "encrypted upstream exchange failed");
                        }
                    }
                }
            })?;

        Ok(Self {
            listen_addr,
            stop,
            worker: Some(worker),
            rollback,
        })
    }

    /// Returns the actual bound loopback socket address.
    pub const fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }
}

impl Drop for LocalDnsProxyGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        if let Some((backend, snap)) = self.rollback.take()
            && let Err(err) = restore_dns_snapshot(backend.as_ref(), &snap)
        {
            tracing::error!(error = %err, "failed to restore DNS snapshot when stopping proxy");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::snapshot::capture_snapshot;
    use crate::traits::{DryRunBackend, PlannedAction};
    use std::net::{IpAddr, Ipv4Addr};

    struct EchoUpstream;

    impl EncryptedUpstream for EchoUpstream {
        fn exchange(&self, query: &[u8]) -> Result<Vec<u8>, String> {
            let mut resp = query.to_vec();
            if let Some(flags) = resp.get_mut(2) {
                *flags |= 0x80;
            }
            Ok(resp)
        }
    }

    #[test]
    fn validates_loopback_only_and_upstream_host() {
        let ok = ProxyConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5354),
            upstream_host: "dns.adguard-dns.com".to_owned(),
            upstream_port: ProxyProtocol::DoQ.default_port(),
            protocol: ProxyProtocol::DoQ,
        };
        assert!(validate_proxy_config(&ok).is_ok());

        let non_loopback = ProxyConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 53),
            ..ok.clone()
        };
        assert!(validate_proxy_config(&non_loopback).is_err());

        let bad_host = ProxyConfig {
            upstream_host: "https://dns.example".to_owned(),
            ..ok
        };
        assert!(validate_proxy_config(&bad_host).is_err());
    }

    #[test]
    fn proxy_forwards_query_and_restores_snapshot_on_drop() {
        let backend = Arc::new(DryRunBackend::with_mock_adapters());
        let snap = capture_snapshot(backend.as_ref(), "pre-proxy").unwrap();

        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let cfg = ProxyConfig {
            listen_addr: addr,
            upstream_host: "dns.quad9.net".to_owned(),
            upstream_port: ProxyProtocol::DoH3.default_port(),
            protocol: ProxyProtocol::DoH3,
        };
        let guard = LocalDnsProxyGuard::start(
            cfg,
            Arc::new(EchoUpstream),
            Some((Arc::clone(&backend) as Arc<dyn NetworkBackend>, snap)),
        )
        .unwrap();

        // Confirm port conflict is detected while running.
        assert!(matches!(
            check_port_available(guard.listen_addr()),
            Err(ProxyError::PortConflict { .. })
        ));

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let query = crate::dns_ping::build_dns_query(0x4242);
        client.send_to(&query, guard.listen_addr()).unwrap();
        let mut buf = [0u8; 512];
        let (len, _) = client.recv_from(&mut buf).unwrap();
        assert!(crate::dns_ping::is_matching_dns_response(
            buf.get(..len).unwrap(),
            0x4242
        ));

        drop(guard);
        assert!(
            backend
                .recorded_actions()
                .iter()
                .any(|a| matches!(a, PlannedAction::ApplyDnsConfig { .. }))
        );
    }
}
