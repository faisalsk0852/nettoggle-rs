//! NetToggle RS library root.
//!
//! - [`traits`] — pure domain types, [`traits::NetworkBackend`], [`traits::DryRunBackend`],
//!   and notification debouncing.
//! - [`config`] — pure TOML profile loader, validator, and atomic writer.
//! - [`snapshot`] — atomic pre-change snapshots, diffing, and rollback planning.
//! - [`adapters`] — Win32 IP Helper adapter enumeration and MIB change notifications.
//! - [`dns`] — Win32 `GetInterfaceDnsSettings` / `SetInterfaceDnsSettings` and
//!   dynamic `DnsFlushResolverCache` wrappers.
//! - [`ics`] — COM `INetSharingManager` worker-thread controller for Windows ICS.
//! - [`system`] — SetupAPI adapter disable/enable bounce recovery, UAC helpers,
//!   single-instance guard, and Desktop shortcut creation.
//! - [`gui`] — native Windows tabbed Dashboard GUI.
//! - [`tray`] — native Windows system tray UI, dynamic context menu, and link-drop alerts.

pub mod adapters;
pub mod config;
pub mod dns;
#[cfg(feature = "tray")]
pub mod gui;
pub mod ics;
pub mod snapshot;
pub mod system;
pub mod traits;
#[cfg(feature = "tray")]
pub mod tray;
