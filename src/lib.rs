//! NetToggle RS library root.
//!
//! - [`traits`] — pure domain types, [`traits::NetworkBackend`], [`traits::DryRunBackend`],
//!   DoH settings, and notification debouncing.
//! - [`config`] — pure TOML profile loader, validator, atomic saver, and latency storage.
//! - [`snapshot`] — atomic pre-change snapshots, immutable initial backup, diffing, and rollback.
//! - [`dns_ping`] — lightweight UDP/53 DNS query latency tester.
//! - [`adapters`] — Win32 IP Helper adapter enumeration and MIB change notifications.
//! - [`dns`] — Win32 `GetInterfaceDnsSettings` / `SetInterfaceDnsSettings` (v1 + v3 DoH)
//!   and dynamic `DnsFlushResolverCache` wrappers.
//! - [`ics`] — COM `INetSharingManager` worker-thread controller for Windows ICS.
//! - [`system`] — SetupAPI adapter restart recovery, UAC helpers, single-instance guard,
//!   and Desktop shortcut creation.
//! - [`gui`] — native Windows tabbed Dashboard GUI.
//! - [`tray`] — native Windows system tray UI, dynamic context menu, and link-drop alerts.
//! - [`updater`] — WinHTTP GitHub Releases checker with SHA-256 verified self-update.
//! - [`proxy`] — opt-in (`encrypted-proxy` feature) loopback DoQ / DoH3 proxy scaffolding.

pub mod adapters;
pub mod config;
pub mod dns;
pub mod dns_ping;
#[cfg(feature = "tray")]
pub mod gui;
pub mod ics;
#[cfg(feature = "encrypted-proxy")]
pub mod proxy;
pub mod snapshot;
pub mod system;
pub mod traits;
#[cfg(feature = "tray")]
pub mod tray;
pub mod updater;
