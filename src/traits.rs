//! Pure domain types, backend trait, error definitions, and dry-run backend for NetToggle RS.
//!
//! This module contains zero Windows API calls so that configuration, formatting,
//! snapshot logic, debouncing, and CLI handlers remain pure and unit-testable.

use std::collections::VecDeque;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical stable identifier for a Windows network adapter.
///
/// Equality and hashing intentionally use `(luid, guid)` rather than friendly names,
/// because friendly names can be renamed or duplicated across virtual adapters.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdapterId {
    /// 64-bit `NET_LUID` value uniquely identifying the interface instance.
    pub luid: u64,
    /// Normalized lowercase hyphenated GUID without braces.
    pub guid: String,
    /// IPv4 interface index (`0` if IPv4 is unavailable on this interface).
    pub if_index: u32,
    /// IPv6 interface index (`0` if IPv6 is unavailable on this interface).
    pub ipv6_if_index: u32,
}

impl AdapterId {
    /// Creates a new [`AdapterId`], normalizing `guid` to lowercase without braces.
    pub fn new(
        luid: u64,
        guid: impl AsRef<str>,
        if_index: u32,
        ipv6_if_index: u32,
    ) -> Result<Self, BackendError> {
        let normalized = normalize_guid(guid.as_ref())?;
        Ok(Self {
            luid,
            guid: normalized,
            if_index,
            ipv6_if_index,
        })
    }

    /// Returns `true` if `selector` matches this adapter's GUID or `NET_LUID`.
    pub fn matches_stable_selector(&self, selector: &str) -> bool {
        let trimmed = selector.trim();
        if let Ok(normalized) = normalize_guid(trimmed) {
            return self.guid == normalized;
        }
        if let Some(parsed_luid) = parse_luid(trimmed) {
            return self.luid == parsed_luid;
        }
        false
    }
}

impl PartialEq for AdapterId {
    fn eq(&self, other: &Self) -> bool {
        self.luid == other.luid && self.guid == other.guid
    }
}

impl Eq for AdapterId {}

impl Hash for AdapterId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.luid.hash(state);
        self.guid.hash(state);
    }
}

impl fmt::Display for AdapterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (luid=0x{:016x})", self.guid, self.luid)
    }
}

/// Logical category of a network adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    /// Wired Ethernet adapter.
    Ethernet,
    /// IEEE 802.11 wireless adapter.
    Wifi,
    /// USB tethering / RNDIS mobile adapter.
    UsbTethering,
    /// VPN, TAP, TUN, or Wintun virtual adapter.
    Vpn,
    /// Cellular / mobile broadband adapter.
    Cellular,
    /// Software loopback interface.
    Loopback,
    /// IP tunnel interface (Teredo, ISATAP, 6to4, etc.).
    Tunnel,
    /// Other virtual switch or filter adapter.
    Virtual,
    /// Unclassified `IF_TYPE` value.
    Other(u32),
}

impl fmt::Display for AdapterKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ethernet => f.write_str("Ethernet"),
            Self::Wifi => f.write_str("Wi-Fi"),
            Self::UsbTethering => f.write_str("USB Tether"),
            Self::Vpn => f.write_str("VPN"),
            Self::Cellular => f.write_str("Cellular"),
            Self::Loopback => f.write_str("Loopback"),
            Self::Tunnel => f.write_str("Tunnel"),
            Self::Virtual => f.write_str("Virtual"),
            Self::Other(code) => write!(f, "Other({code})"),
        }
    }
}

/// Operational link status of a network adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationalStatus {
    /// Interface is up and able to pass packets.
    Up,
    /// Interface is down.
    Down,
    /// Interface is running diagnostics/tests.
    Testing,
    /// Status cannot be determined.
    Unknown,
    /// Interface is waiting on an external event.
    Dormant,
    /// Hardware or virtual component is absent.
    NotPresent,
    /// Dependent lower-layer interface is down.
    LowerLayerDown,
}

impl OperationalStatus {
    /// Returns `true` when the adapter operational status is [`OperationalStatus::Up`].
    pub const fn is_up(self) -> bool {
        matches!(self, Self::Up)
    }
}

impl fmt::Display for OperationalStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Up => "Up",
            Self::Down => "Down",
            Self::Testing => "Testing",
            Self::Unknown => "Unknown",
            Self::Dormant => "Dormant",
            Self::NotPresent => "NotPresent",
            Self::LowerLayerDown => "LowerLayerDown",
        };
        f.write_str(label)
    }
}

/// Snapshot of a single network adapter discovered on the host.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdapterInfo {
    /// Stable interface identifier (`NET_LUID`, GUID, and indices).
    pub id: AdapterId,
    /// User-visible friendly connection name (e.g. `"Ethernet"` or `"Wi-Fi"`).
    pub friendly_name: String,
    /// Interface alias returned by `ConvertInterfaceLuidToAlias`.
    pub interface_alias: String,
    /// Hardware/driver description string.
    pub description: String,
    /// Classified adapter category.
    pub kind: AdapterKind,
    /// Current operational status.
    pub status: OperationalStatus,
    /// Formatted MAC address (`AA:BB:CC:DD:EE:FF`) when present.
    pub mac_address: Option<String>,
    /// Maximum transmission unit in bytes.
    pub mtu: u32,
    /// Transmit link speed in bits per second (`None` if unknown).
    pub transmit_link_speed_bps: Option<u64>,
    /// Receive link speed in bits per second (`None` if unknown).
    pub receive_link_speed_bps: Option<u64>,
    /// Assigned unicast IPv4 addresses.
    pub ipv4_addresses: Vec<Ipv4Addr>,
    /// Assigned unicast IPv6 addresses.
    pub ipv6_addresses: Vec<Ipv6Addr>,
    /// Active default gateway addresses.
    pub default_gateways: Vec<IpAddr>,
    /// `true` when the routing table contains a `0.0.0.0/0` or `::/0` route on this adapter.
    pub has_default_route: bool,
    /// Active DNS server addresses configured or received via DHCP.
    pub dns_servers: Vec<IpAddr>,
    /// `true` when `IP_ADAPTER_DHCP_ENABLED` is set on the adapter.
    pub dhcp_v4_enabled: bool,
    /// `true` when the IPv4 protocol stack is bound and enabled.
    pub ipv4_enabled: bool,
    /// `true` when the IPv6 protocol stack is bound and enabled.
    pub ipv6_enabled: bool,
}

impl AdapterInfo {
    /// Returns `true` if this interface is a software loopback adapter.
    pub const fn is_loopback(&self) -> bool {
        matches!(self.kind, AdapterKind::Loopback)
    }

    /// Returns the best available link speed (transmit, falling back to receive).
    pub fn link_speed_bps(&self) -> Option<u64> {
        self.transmit_link_speed_bps.or(self.receive_link_speed_bps)
    }
}

/// DNS configuration mode for an adapter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DnsConfig {
    /// Obtain DNS servers automatically via DHCP / router advertisement.
    Dhcp,
    /// Use explicit static DNS server addresses.
    Static {
        /// Ordered IPv4 DNS server addresses.
        ipv4: Vec<Ipv4Addr>,
        /// Ordered IPv6 DNS server addresses.
        ipv6: Vec<Ipv6Addr>,
    },
}

/// DNS-over-HTTPS (DoH) encryption mode for a static DNS profile or adapter.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DohMode {
    /// Plain UDP/TCP DNS (no DoH encryption).
    #[default]
    Off,
    /// Enable Windows automatic DoH template discovery for known servers.
    Auto,
    /// Encrypt with the configured HTTPS template and allow UDP fallback.
    AutoFallback,
    /// Enforce encrypted DoH only (do not fall back to plaintext UDP).
    Strict,
}

impl DohMode {
    /// Returns a concise user-facing label for GUI tables and dropdowns.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::Auto => "Auto",
            Self::AutoFallback => "On (Fallback)",
            Self::Strict => "Strict",
        }
    }

    /// Parses a DoH mode from config/CLI/GUI strings.
    pub fn parse_str(input: &str) -> Option<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "" | "off" | "none" | "disabled" => Some(Self::Off),
            "auto" => Some(Self::Auto),
            "auto_fallback" | "fallback" | "on_fallback" | "on (fallback)" => {
                Some(Self::AutoFallback)
            }
            "strict" | "on" | "enabled" => Some(Self::Strict),
            _ => None,
        }
    }

    /// Returns `true` when this mode expects an explicit `https://` DoH template URL.
    pub const fn requires_template(self) -> bool {
        matches!(self, Self::AutoFallback | Self::Strict)
    }
}

impl fmt::Display for DohMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Optional Windows 11 native DoH settings paired with a DNS profile or adapter.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DohSettings {
    /// Selected DoH mode.
    #[serde(default)]
    pub mode: DohMode,
    /// HTTPS DoH template URL (e.g. `https://cloudflare-dns.com/dns-query`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
}

/// DNS-over-TLS (DoT, port 853) encryption mode for Windows 11 24H2+ (`netsh dnsclient`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DotMode {
    /// Do not configure DoT encryption.
    #[default]
    Off,
    /// Enable automatic DoT upgrade (falls back if OS build lacks DoT support).
    Auto,
    /// Encrypt via DoT with `dothost` and allow UDP fallback.
    AutoFallback,
    /// Enforce strict DoT only (`udpfallback=no`); fails if OS lacks DoT support.
    Strict,
}

impl DotMode {
    /// Returns a concise user-facing label for GUI tables and dropdowns.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::Auto => "Auto",
            Self::AutoFallback => "On (Fallback)",
            Self::Strict => "Strict",
        }
    }

    /// Parses a DoT mode from config/CLI/GUI strings.
    pub fn parse_str(input: &str) -> Option<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "" | "off" | "none" | "disabled" => Some(Self::Off),
            "auto" => Some(Self::Auto),
            "auto_fallback" | "fallback" | "on_fallback" | "on (fallback)" => {
                Some(Self::AutoFallback)
            }
            "strict" | "on" | "enabled" => Some(Self::Strict),
            _ => None,
        }
    }

    /// Returns `true` when this mode expects an explicit DoT hostname (`dns.example:853`).
    pub const fn requires_host(self) -> bool {
        matches!(self, Self::AutoFallback | Self::Strict)
    }
}

impl fmt::Display for DotMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Optional Windows 11 24H2+ native DoT settings paired with a DNS profile or adapter.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DotSettings {
    /// Selected DoT mode.
    #[serde(default)]
    pub mode: DotMode,
    /// DoT hostname (and optional `:port`, defaulting to `:853`), e.g. `one.one.one.one`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

/// Named DNS profile selected via CLI or system tray menu.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DnsProfile {
    /// Profile key (e.g. `"dhcp"`, `"cloudflare"`, `"quad9"`).
    pub name: String,
    /// DNS mode and server lists to apply.
    pub config: DnsConfig,
    /// Optional DoH encryption settings applied on Windows 11+.
    #[serde(default)]
    pub doh: DohSettings,
    /// Optional DoT encryption settings applied via `netsh dnsclient` on Windows 11 24H2+.
    #[serde(default)]
    pub dot: DotSettings,
}

/// Per-address-family DNS configuration state read from or written to Windows.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DnsFamilyConfig<T> {
    /// Obtain DNS servers automatically via DHCP / router advertisements.
    Dhcp,
    /// Use explicit static DNS server addresses.
    Static {
        /// Ordered DNS servers for this address family.
        servers: Vec<T>,
    },
    /// This address family stack is not enabled or not present on the interface.
    Unavailable,
}

/// Combined IPv4 and IPv6 DNS configuration for a single adapter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdapterDnsConfig {
    /// IPv4 DNS settings.
    pub ipv4: DnsFamilyConfig<Ipv4Addr>,
    /// IPv6 DNS settings.
    pub ipv6: DnsFamilyConfig<Ipv6Addr>,
    /// Optional DoH encryption state (defaults to `Off` for backward compatibility).
    #[serde(default)]
    pub doh: DohSettings,
    /// Optional DoT encryption state (defaults to `Off` for backward compatibility).
    #[serde(default)]
    pub dot: DotSettings,
}

impl AdapterDnsConfig {
    /// Builds an [`AdapterDnsConfig`] from a high-level [`DnsConfig`] profile.
    pub fn from_profile_config(config: &DnsConfig, ipv6_available: bool) -> Self {
        Self::from_profile_with_encryption(
            config,
            ipv6_available,
            &DohSettings::default(),
            &DotSettings::default(),
        )
    }

    /// Builds an [`AdapterDnsConfig`] from a [`DnsConfig`] and optional [`DohSettings`].
    pub fn from_profile_with_doh(
        config: &DnsConfig,
        ipv6_available: bool,
        doh: &DohSettings,
    ) -> Self {
        Self::from_profile_with_encryption(config, ipv6_available, doh, &DotSettings::default())
    }

    /// Builds an [`AdapterDnsConfig`] with optional DoH and DoT encryption settings.
    pub fn from_profile_with_encryption(
        config: &DnsConfig,
        ipv6_available: bool,
        doh: &DohSettings,
        dot: &DotSettings,
    ) -> Self {
        match config {
            DnsConfig::Dhcp => Self {
                ipv4: DnsFamilyConfig::Dhcp,
                ipv6: if ipv6_available {
                    DnsFamilyConfig::Dhcp
                } else {
                    DnsFamilyConfig::Unavailable
                },
                doh: DohSettings::default(),
                dot: DotSettings::default(),
            },
            DnsConfig::Static { ipv4, ipv6 } => Self {
                ipv4: if ipv4.is_empty() {
                    DnsFamilyConfig::Dhcp
                } else {
                    DnsFamilyConfig::Static {
                        servers: ipv4.clone(),
                    }
                },
                ipv6: if !ipv6_available {
                    DnsFamilyConfig::Unavailable
                } else if ipv6.is_empty() {
                    // Reset static IPv6 DNS when a profile defines IPv4-only servers
                    // so queries cannot silently leak to a previously set static IPv6 server.
                    DnsFamilyConfig::Dhcp
                } else {
                    DnsFamilyConfig::Static {
                        servers: ipv6.clone(),
                    }
                },
                doh: doh.clone(),
                dot: dot.clone(),
            },
        }
    }
}

/// Role assigned to an adapter in Windows Internet Connection Sharing (ICS).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IcsRole {
    /// Sharing is disabled on this adapter.
    None,
    /// Public internet-facing uplink adapter (`ICSSHARINGTYPE_PUBLIC`).
    Public,
    /// Private shared LAN/USB/hotspot adapter (`ICSSHARINGTYPE_PRIVATE`).
    Private,
}

/// ICS sharing state for a single adapter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IcsEntry {
    /// Stable adapter identifier.
    pub adapter_id: AdapterId,
    /// Friendly name captured alongside the stable ID for display.
    pub friendly_name: String,
    /// Current ICS sharing role.
    pub role: IcsRole,
}

/// Snapshot of system-wide Windows ICS state.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct IcsState {
    /// `true` when the `SharedAccess` service is available and queryable.
    pub service_available: bool,
    /// Sharing role entries for eligible adapters.
    pub entries: Vec<IcsEntry>,
}

impl IcsState {
    /// Returns the currently shared public adapter, if any.
    pub fn public_adapter(&self) -> Option<&IcsEntry> {
        self.entries
            .iter()
            .find(|entry| entry.role == IcsRole::Public)
    }

    /// Returns the currently shared private adapter, if any.
    pub fn private_adapter(&self) -> Option<&IcsEntry> {
        self.entries
            .iter()
            .find(|entry| entry.role == IcsRole::Private)
    }
}

/// IP address family reported in link-change callbacks.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFamily {
    /// IPv4 (`AF_INET`).
    Ipv4,
    /// IPv6 (`AF_INET6`).
    Ipv6,
    /// Other or unspecified address family code.
    Unknown(u16),
}

impl fmt::Display for IpFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4 => f.write_str("IPv4"),
            Self::Ipv6 => f.write_str("IPv6"),
            Self::Unknown(code) => write!(f, "AF({code})"),
        }
    }
}

/// Kind of MIB change notification received from IP Helper.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkChangeKind {
    /// Existing interface or address parameter changed.
    Modified,
    /// New interface or address instance added.
    Added,
    /// Existing interface or address instance removed.
    Deleted,
    /// Initial snapshot notification emitted upon registration.
    Initial,
}

impl fmt::Display for LinkChangeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Modified => "modified",
            Self::Added => "added",
            Self::Deleted => "deleted",
            Self::Initial => "initial",
        };
        f.write_str(label)
    }
}

/// Lightweight event emitted from non-blocking IP Helper change callbacks.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum NetworkChangeEvent {
    /// Event from `NotifyIpInterfaceChange`.
    InterfaceChange {
        /// `NET_LUID` value of the affected interface.
        luid: u64,
        /// Interface index of the affected interface.
        if_index: u32,
        /// Address family of the interface row.
        family: IpFamily,
        /// Whether the interface reports connected media/link state.
        connected: bool,
        /// MIB notification type.
        kind: LinkChangeKind,
    },
    /// Event from `NotifyUnicastIpAddressChange`.
    UnicastAddressChange {
        /// `NET_LUID` value of the affected interface.
        luid: u64,
        /// Interface index of the affected interface.
        if_index: u32,
        /// Added, modified, or removed unicast IP address.
        address: IpAddr,
        /// MIB notification type.
        kind: LinkChangeKind,
    },
}

/// Typed errors returned by [`NetworkBackend`] implementations and pure helpers.
#[derive(Debug, Error)]
pub enum BackendError {
    /// Win32 API call returned a non-success error code.
    #[error("Win32 call `{operation}` failed for `{target}` (code {code:#010x}): {message}")]
    Win32 {
        /// Name of the Win32 operation that failed.
        operation: &'static str,
        /// Adapter identifier or logical target.
        target: String,
        /// Raw `WIN32_ERROR` code.
        code: u32,
        /// Contextual human-readable message.
        message: String,
    },
    /// COM call returned a failing `HRESULT`.
    #[error("COM call `{operation}` failed for `{target}` (HRESULT {code:#010x}): {message}")]
    HResult {
        /// Name of the COM operation that failed.
        operation: &'static str,
        /// Adapter identifier or logical target.
        target: String,
        /// Raw `HRESULT` code.
        code: i32,
        /// Contextual human-readable message.
        message: String,
    },
    /// Operation requires administrator elevation (`ERROR_ACCESS_DENIED` / `E_ACCESSDENIED`).
    #[error(
        "Administrator privileges are required for `{operation}` on `{target}` ({raw_code}). Re-run elevated or approve the UAC prompt."
    )]
    AccessDenied {
        /// Name of the operation requiring elevation.
        operation: &'static str,
        /// Target adapter or resource.
        target: String,
        /// Formatted raw Win32 or HRESULT code.
        raw_code: String,
    },
    /// The Windows `SharedAccess` (ICS) service is unavailable, stopped, or disabled.
    #[error(
        "ICS operation `{operation}` failed because the Windows `SharedAccess` service is unavailable: {detail}. Enable or start the Internet Connection Sharing (ICS) service (`SharedAccess`) and try again."
    )]
    SharedAccessUnavailable {
        /// Name of the ICS operation that failed.
        operation: &'static str,
        /// Additional diagnostic detail.
        detail: String,
    },
    /// Adapter does not currently have IPv6 enabled.
    #[error("IPv6 stack is unavailable on adapter `{adapter}`; skipping IPv6 DNS settings")]
    Ipv6Unavailable {
        /// Target adapter identifier.
        adapter: String,
    },
    /// No adapter matched the provided identifier or selector.
    #[error("No network adapter matched `{selector}`")]
    AdapterNotFound {
        /// User-supplied or stored selector.
        selector: String,
    },
    /// Validation error on user or caller input.
    #[error("Invalid input for `{field}`: {detail}")]
    InvalidInput {
        /// Field or parameter name.
        field: &'static str,
        /// Explanation of why validation failed.
        detail: String,
    },
    /// UTF-16 or narrow string conversion failed bounds or encoding checks.
    #[error("String conversion failed for `{field}`: {detail}")]
    Utf16Conversion {
        /// Field name being converted.
        field: &'static str,
        /// Reason conversion failed.
        detail: String,
    },
    /// Feature belongs to a later implementation phase.
    #[error("`{feature}` is not implemented yet (scheduled for Phase {phase})")]
    NotImplemented {
        /// Human-readable feature name.
        feature: &'static str,
        /// Implementation phase number.
        phase: u8,
    },
    /// Internal worker or notification channel closed unexpectedly.
    #[error("Internal channel closed for `{component}`")]
    ChannelClosed {
        /// Component owning the channel.
        component: &'static str,
    },
}

impl BackendError {
    /// Builds a typed error from a raw `WIN32_ERROR` code, mapping access denied cleanly.
    pub fn from_win32(
        operation: &'static str,
        target: impl Into<String>,
        code: u32,
        message: impl Into<String>,
    ) -> Self {
        const WIN32_ERROR_ACCESS_DENIED: u32 = 5;
        let target = target.into();
        if code == WIN32_ERROR_ACCESS_DENIED {
            Self::AccessDenied {
                operation,
                target,
                raw_code: format!("WIN32_ERROR({code})"),
            }
        } else {
            Self::Win32 {
                operation,
                target,
                code,
                message: message.into(),
            }
        }
    }

    /// Builds a typed error from a raw `HRESULT`, mapping `E_ACCESSDENIED` cleanly.
    pub fn from_hresult(
        operation: &'static str,
        target: impl Into<String>,
        code: i32,
        message: impl Into<String>,
    ) -> Self {
        const E_ACCESSDENIED_BITS: i32 = 0x8007_0005_u32 as i32;
        let target = target.into();
        if code == E_ACCESSDENIED_BITS {
            Self::AccessDenied {
                operation,
                target,
                raw_code: format!("HRESULT({code:#010x})"),
            }
        } else {
            Self::HResult {
                operation,
                target,
                code,
                message: message.into(),
            }
        }
    }
}

/// Platform abstraction boundary isolating all Win32, IP Helper, DNS, and COM operations.
pub trait NetworkBackend: Send + Sync {
    /// Enumerates current network adapters and their addressing/link metadata.
    fn list_adapters(&self) -> Result<Vec<AdapterInfo>, BackendError>;

    /// Queries the current Windows Internet Connection Sharing (ICS) state.
    fn get_ics_state(&self) -> Result<IcsState, BackendError>;

    /// Reads the exact per-family DNS configuration (DHCP vs static) for `adapter`.
    fn get_adapter_dns_config(&self, adapter: &AdapterId)
    -> Result<AdapterDnsConfig, BackendError>;

    /// Applies an explicit per-family DNS configuration (used for exact snapshot rollback).
    fn apply_adapter_dns_config(
        &self,
        adapter: &AdapterId,
        config: &AdapterDnsConfig,
    ) -> Result<(), BackendError>;

    /// Applies a DNS profile to the adapter identified by `adapter`.
    fn apply_dns(&self, adapter: &AdapterId, profile: &DnsProfile) -> Result<(), BackendError>;

    /// Flushes the Windows DNS resolver cache.
    fn flush_dns(&self) -> Result<(), BackendError>;

    /// Enables ICS from `public_adapter` to `private_adapter`.
    fn enable_ics(
        &self,
        public_adapter: &AdapterId,
        private_adapter: &AdapterId,
    ) -> Result<(), BackendError>;

    /// Disables ICS on all shared adapters.
    fn disable_ics(&self) -> Result<(), BackendError>;

    /// Disables and re-enables `adapter`, waiting `restart_wait_ms` milliseconds between
    /// disable and enable, and optionally arming an auto-revert timeout.
    fn reset_adapter(
        &self,
        adapter: &AdapterId,
        restart_wait_ms: u64,
        revert_timeout_secs: Option<u64>,
    ) -> Result<(), BackendError>;
}

/// Recorded mutation intent emitted by [`DryRunBackend`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PlannedAction {
    /// Planned per-adapter DNS profile change.
    ApplyDns {
        /// Target adapter identifier.
        adapter: AdapterId,
        /// Previous active DNS servers observed on the adapter.
        previous_dns: Vec<IpAddr>,
        /// Profile name requested.
        profile_name: String,
        /// Target DNS configuration.
        target: DnsConfig,
    },
    /// Planned exact per-family DNS restore/update.
    ApplyDnsConfig {
        /// Target adapter identifier.
        adapter: AdapterId,
        /// Previous per-family DNS configuration.
        previous: AdapterDnsConfig,
        /// Target per-family DNS configuration.
        target: AdapterDnsConfig,
    },
    /// Planned DNS resolver cache flush.
    FlushDns,
    /// Planned ICS public-to-private enablement.
    EnableIcs {
        /// Public uplink adapter.
        public_adapter: AdapterId,
        /// Private downstream adapter.
        private_adapter: AdapterId,
        /// Previously recorded ICS state.
        previous_state: IcsState,
    },
    /// Planned ICS disablement.
    DisableIcs {
        /// Previously recorded ICS state.
        previous_state: IcsState,
    },
    /// Planned adapter disable/enable bounce.
    ResetAdapter {
        /// Target adapter identifier.
        adapter: AdapterId,
        /// `true` if the adapter carries an active default route.
        carries_default_route: bool,
        /// Delay between disable and re-enable in milliseconds.
        restart_wait_ms: u64,
        /// Optional auto-revert timeout in seconds.
        revert_timeout_secs: Option<u64>,
    },
}

/// Safe non-mutating [`NetworkBackend`] that logs and records every planned mutation.
#[derive(Debug)]
pub struct DryRunBackend {
    adapters: Vec<AdapterInfo>,
    ics_state: IcsState,
    actions: Mutex<Vec<PlannedAction>>,
}

impl DryRunBackend {
    /// Constructs a [`DryRunBackend`] from a pre-fetched adapter and ICS snapshot.
    pub fn from_snapshot(adapters: Vec<AdapterInfo>, ics_state: IcsState) -> Self {
        Self {
            adapters,
            ics_state,
            actions: Mutex::new(Vec::new()),
        }
    }

    /// Constructs a [`DryRunBackend`] populated with realistic synthetic adapters for tests.
    pub fn with_mock_adapters() -> Self {
        let ethernet_id = AdapterId {
            luid: 0x0006_0000_0000_0001,
            guid: "11111111-2222-3333-4444-555555555551".to_owned(),
            if_index: 7,
            ipv6_if_index: 7,
        };
        let wifi_id = AdapterId {
            luid: 0x0047_0000_0000_0002,
            guid: "11111111-2222-3333-4444-555555555552".to_owned(),
            if_index: 12,
            ipv6_if_index: 12,
        };
        let usb_id = AdapterId {
            luid: 0x0006_0000_0000_0003,
            guid: "11111111-2222-3333-4444-555555555553".to_owned(),
            if_index: 18,
            ipv6_if_index: 0,
        };
        let adapters = vec![
            AdapterInfo {
                id: ethernet_id,
                friendly_name: "Ethernet".to_owned(),
                interface_alias: "Ethernet".to_owned(),
                description: "Realtek PCIe GbE Family Controller".to_owned(),
                kind: AdapterKind::Ethernet,
                status: OperationalStatus::Up,
                mac_address: Some("AA:BB:CC:DD:EE:01".to_owned()),
                mtu: 1500,
                transmit_link_speed_bps: Some(1_000_000_000),
                receive_link_speed_bps: Some(1_000_000_000),
                ipv4_addresses: vec![Ipv4Addr::new(192, 168, 1, 50)],
                ipv6_addresses: vec![Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 10)],
                default_gateways: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
                has_default_route: true,
                dns_servers: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
                dhcp_v4_enabled: true,
                ipv4_enabled: true,
                ipv6_enabled: true,
            },
            AdapterInfo {
                id: wifi_id,
                friendly_name: "Wi-Fi".to_owned(),
                interface_alias: "Wi-Fi".to_owned(),
                description: "Intel(R) Wi-Fi 6 AX201".to_owned(),
                kind: AdapterKind::Wifi,
                status: OperationalStatus::Down,
                mac_address: Some("AA:BB:CC:DD:EE:02".to_owned()),
                mtu: 1500,
                transmit_link_speed_bps: None,
                receive_link_speed_bps: None,
                ipv4_addresses: Vec::new(),
                ipv6_addresses: Vec::new(),
                default_gateways: Vec::new(),
                has_default_route: false,
                dns_servers: Vec::new(),
                dhcp_v4_enabled: true,
                ipv4_enabled: true,
                ipv6_enabled: true,
            },
            AdapterInfo {
                id: usb_id,
                friendly_name: "USB Ethernet".to_owned(),
                interface_alias: "USB Ethernet".to_owned(),
                description: "Remote NDIS Compatible Device".to_owned(),
                kind: AdapterKind::UsbTethering,
                status: OperationalStatus::Up,
                mac_address: Some("AA:BB:CC:DD:EE:03".to_owned()),
                mtu: 1500,
                transmit_link_speed_bps: Some(425_984_000),
                receive_link_speed_bps: Some(425_984_000),
                ipv4_addresses: vec![Ipv4Addr::new(192, 168, 137, 1)],
                ipv6_addresses: Vec::new(),
                default_gateways: Vec::new(),
                has_default_route: false,
                dns_servers: Vec::new(),
                dhcp_v4_enabled: false,
                ipv4_enabled: true,
                ipv6_enabled: false,
            },
        ];
        let ics_state = IcsState {
            service_available: true,
            entries: Vec::new(),
        };
        Self::from_snapshot(adapters, ics_state)
    }

    /// Returns a clone of all [`PlannedAction`] items recorded so far.
    pub fn recorded_actions(&self) -> Vec<PlannedAction> {
        let guard = self.actions.lock().unwrap_or_else(PoisonError::into_inner);
        guard.clone()
    }

    fn record(&self, action: PlannedAction) {
        let mut guard = self.actions.lock().unwrap_or_else(PoisonError::into_inner);
        guard.push(action);
    }

    fn find_by_id(&self, id: &AdapterId) -> Result<&AdapterInfo, BackendError> {
        self.adapters
            .iter()
            .find(|adapter| &adapter.id == id)
            .ok_or_else(|| BackendError::AdapterNotFound {
                selector: id.to_string(),
            })
    }
}

impl NetworkBackend for DryRunBackend {
    fn list_adapters(&self) -> Result<Vec<AdapterInfo>, BackendError> {
        Ok(self.adapters.clone())
    }

    fn get_ics_state(&self) -> Result<IcsState, BackendError> {
        Ok(self.ics_state.clone())
    }

    fn get_adapter_dns_config(
        &self,
        adapter: &AdapterId,
    ) -> Result<AdapterDnsConfig, BackendError> {
        let info = self.find_by_id(adapter)?;
        let ipv4_servers: Vec<Ipv4Addr> = info
            .dns_servers
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            })
            .collect();
        let ipv6_servers: Vec<Ipv6Addr> = info
            .dns_servers
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(_) => None,
                IpAddr::V6(v6) => Some(*v6),
            })
            .collect();
        let ipv4 = if info.dhcp_v4_enabled || ipv4_servers.is_empty() {
            DnsFamilyConfig::Dhcp
        } else {
            DnsFamilyConfig::Static {
                servers: ipv4_servers,
            }
        };
        let ipv6 = if !info.ipv6_enabled {
            DnsFamilyConfig::Unavailable
        } else if ipv6_servers.is_empty() {
            DnsFamilyConfig::Dhcp
        } else {
            DnsFamilyConfig::Static {
                servers: ipv6_servers,
            }
        };
        Ok(AdapterDnsConfig {
            ipv4,
            ipv6,
            doh: DohSettings::default(),
            dot: DotSettings::default(),
        })
    }

    fn apply_adapter_dns_config(
        &self,
        adapter: &AdapterId,
        config: &AdapterDnsConfig,
    ) -> Result<(), BackendError> {
        let info = self.find_by_id(adapter)?;
        let previous = self.get_adapter_dns_config(adapter)?;
        tracing::info!(
            adapter = %info.friendly_name,
            luid = format_args!("{:#018x}", info.id.luid),
            guid = %info.id.guid,
            previous = ?previous,
            target = ?config,
            "dry-run: would apply explicit per-family DNS config"
        );
        self.record(PlannedAction::ApplyDnsConfig {
            adapter: info.id.clone(),
            previous,
            target: config.clone(),
        });
        Ok(())
    }

    fn apply_dns(&self, adapter: &AdapterId, profile: &DnsProfile) -> Result<(), BackendError> {
        let info = self.find_by_id(adapter)?;
        if let DnsConfig::Static { ipv4, ipv6 } = &profile.config {
            if ipv4.is_empty() && ipv6.is_empty() {
                return Err(BackendError::InvalidInput {
                    field: "profile.config",
                    detail: format!("static DNS profile `{}` defines no servers", profile.name),
                });
            }
            if !info.ipv6_enabled && !ipv6.is_empty() {
                tracing::warn!(
                    adapter = %info.friendly_name,
                    luid = format_args!("{:#018x}", info.id.luid),
                    guid = %info.id.guid,
                    "dry-run: adapter lacks IPv6; IPv6 DNS servers would be skipped"
                );
            }
        }
        tracing::info!(
            adapter = %info.friendly_name,
            luid = format_args!("{:#018x}", info.id.luid),
            guid = %info.id.guid,
            previous_dns = ?info.dns_servers,
            profile = %profile.name,
            target = ?profile.config,
            "dry-run: would apply DNS profile"
        );
        self.record(PlannedAction::ApplyDns {
            adapter: info.id.clone(),
            previous_dns: info.dns_servers.clone(),
            profile_name: profile.name.clone(),
            target: profile.config.clone(),
        });
        Ok(())
    }

    fn flush_dns(&self) -> Result<(), BackendError> {
        tracing::info!("dry-run: would call DnsFlushResolverCache");
        self.record(PlannedAction::FlushDns);
        Ok(())
    }

    fn enable_ics(
        &self,
        public_adapter: &AdapterId,
        private_adapter: &AdapterId,
    ) -> Result<(), BackendError> {
        if public_adapter == private_adapter {
            return Err(BackendError::InvalidInput {
                field: "ics_adapters",
                detail: "public and private ICS adapters must be distinct".to_owned(),
            });
        }
        let public = self.find_by_id(public_adapter)?;
        let private = self.find_by_id(private_adapter)?;
        tracing::info!(
            public_adapter = %public.friendly_name,
            public_luid = format_args!("{:#018x}", public.id.luid),
            public_guid = %public.id.guid,
            private_adapter = %private.friendly_name,
            private_luid = format_args!("{:#018x}", private.id.luid),
            private_guid = %private.id.guid,
            previous_ics = ?self.ics_state,
            "dry-run: would enable ICS sharing pair"
        );
        self.record(PlannedAction::EnableIcs {
            public_adapter: public.id.clone(),
            private_adapter: private.id.clone(),
            previous_state: self.ics_state.clone(),
        });
        Ok(())
    }

    fn disable_ics(&self) -> Result<(), BackendError> {
        tracing::info!(
            previous_ics = ?self.ics_state,
            "dry-run: would disable ICS on all shared adapters"
        );
        self.record(PlannedAction::DisableIcs {
            previous_state: self.ics_state.clone(),
        });
        Ok(())
    }

    fn reset_adapter(
        &self,
        adapter: &AdapterId,
        restart_wait_ms: u64,
        revert_timeout_secs: Option<u64>,
    ) -> Result<(), BackendError> {
        let info = self.find_by_id(adapter)?;
        if info.has_default_route {
            tracing::warn!(
                adapter = %info.friendly_name,
                luid = format_args!("{:#018x}", info.id.luid),
                guid = %info.id.guid,
                restart_wait_ms,
                revert_timeout_secs = ?revert_timeout_secs,
                "dry-run: target adapter carries the active default route; confirmation and auto-revert recommended"
            );
        }
        tracing::info!(
            adapter = %info.friendly_name,
            luid = format_args!("{:#018x}", info.id.luid),
            guid = %info.id.guid,
            previous_status = %info.status,
            target_status = "Down -> Up",
            carries_default_route = info.has_default_route,
            restart_wait_ms,
            revert_timeout_secs = ?revert_timeout_secs,
            "dry-run: would restart adapter"
        );
        self.record(PlannedAction::ResetAdapter {
            adapter: info.id.clone(),
            carries_default_route: info.has_default_route,
            restart_wait_ms,
            revert_timeout_secs,
        });
        Ok(())
    }
}

/// Time-injectable debouncer that coalesces rapid network notification bursts.
///
/// A maximum wait cap of `3 * window` ensures continuous address churn cannot
/// postpone flushing indefinitely.
#[derive(Debug)]
pub struct EventDebouncer {
    window: Duration,
    max_wait: Duration,
    pending: VecDeque<NetworkChangeEvent>,
    first_event_at: Option<Instant>,
    last_event_at: Option<Instant>,
}

impl EventDebouncer {
    /// Creates a new [`EventDebouncer`] with the specified coalescing window.
    pub fn new(window: Duration) -> Self {
        let max_wait = window.saturating_mul(3);
        Self {
            window,
            max_wait,
            pending: VecDeque::new(),
            first_event_at: None,
            last_event_at: None,
        }
    }

    /// Buffers `event` observed at `now`.
    pub fn push(&mut self, event: NetworkChangeEvent, now: Instant) {
        if self.first_event_at.is_none() {
            self.first_event_at = Some(now);
        }
        self.last_event_at = Some(now);
        self.pending.push_back(event);
    }

    /// Returns the next timestamp when buffered events should flush, if any.
    pub fn next_deadline(&self) -> Option<Instant> {
        let first = self.first_event_at?;
        let last = self.last_event_at?;
        let trailing = last.checked_add(self.window).unwrap_or(last);
        let cap = first.checked_add(self.max_wait).unwrap_or(first);
        Some(trailing.min(cap))
    }

    /// Flushes and returns buffered events if the debounce deadline has elapsed at `now`.
    pub fn poll_ready(&mut self, now: Instant) -> Option<Vec<NetworkChangeEvent>> {
        let deadline = self.next_deadline()?;
        if now >= deadline {
            self.first_event_at = None;
            self.last_event_at = None;
            Some(self.pending.drain(..).collect())
        } else {
            None
        }
    }

    /// Returns `true` when there are no buffered events.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

/// Formats GUID components into canonical lowercase hyphenated form without braces.
pub fn format_guid(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> String {
    let [d0, d1, d2, d3, d4, d5, d6, d7] = data4;
    format!(
        "{data1:08x}-{data2:04x}-{data3:04x}-{d0:02x}{d1:02x}-{d2:02x}{d3:02x}{d4:02x}{d5:02x}{d6:02x}{d7:02x}"
    )
}

/// Validates and normalizes a GUID string (with or without outer `{}`) to lowercase hyphenated form.
pub fn normalize_guid(input: &str) -> Result<String, BackendError> {
    let trimmed = input.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(trimmed);

    let mut parts = inner.split('-');
    let expected = [8usize, 4, 4, 4, 12];
    for len in expected {
        let part = parts.next().ok_or_else(|| BackendError::InvalidInput {
            field: "guid",
            detail: format!("`{input}` does not match 8-4-4-4-12 GUID format"),
        })?;
        if part.len() != len || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BackendError::InvalidInput {
                field: "guid",
                detail: format!("`{input}` has invalid GUID segment `{part}`"),
            });
        }
    }
    if parts.next().is_some() {
        return Err(BackendError::InvalidInput {
            field: "guid",
            detail: format!("`{input}` has too many hyphen-separated segments"),
        });
    }
    Ok(inner.to_ascii_lowercase())
}

/// Parses a `NET_LUID` from a hex (`0x...`) or decimal string.
pub fn parse_luid(input: &str) -> Option<u64> {
    let trimmed = input.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// Formats a physical address byte slice as uppercase colon-separated octets.
pub fn format_mac(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.iter().all(|b| *b == 0) {
        return None;
    }
    let formatted: Vec<String> = bytes.iter().map(|b| format!("{b:02X}")).collect();
    Some(formatted.join(":"))
}

/// Formats a link speed in bits per second as a human-readable string.
pub fn format_link_speed(bps: Option<u64>) -> String {
    match bps {
        None | Some(0) => "N/A".to_owned(),
        Some(rate) if rate >= 1_000_000_000 => {
            format!("{:.1} Gbps", rate as f64 / 1_000_000_000.0)
        }
        Some(rate) if rate >= 1_000_000 => format!("{:.1} Mbps", rate as f64 / 1_000_000.0),
        Some(rate) if rate >= 1_000 => format!("{:.1} Kbps", rate as f64 / 1_000.0),
        Some(rate) => format!("{rate} bps"),
    }
}

/// Classifies an adapter using `IF_TYPE` constants and heuristic substring checks on names.
pub fn classify_adapter_kind(if_type: u32, description: &str, friendly_name: &str) -> AdapterKind {
    const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
    const IF_TYPE_PPP: u32 = 23;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_TYPE_PROP_VIRTUAL: u32 = 53;
    const IF_TYPE_IEEE80211: u32 = 71;
    const IF_TYPE_TUNNEL: u32 = 131;
    const IF_TYPE_WWANPP: u32 = 243;
    const IF_TYPE_WWANPP2: u32 = 244;

    if if_type == IF_TYPE_SOFTWARE_LOOPBACK {
        return AdapterKind::Loopback;
    }

    let combined = format!("{description} {friendly_name}").to_ascii_lowercase();
    if [
        "wintun",
        "wireguard",
        "tap-windows",
        "openvpn",
        "tailscale",
        "zerotier",
        "nordlynx",
        "vpn",
    ]
    .iter()
    .any(|needle| combined.contains(needle))
    {
        return AdapterKind::Vpn;
    }
    if [
        "remote ndis",
        "rndis",
        "usb ethernet",
        "usb tethering",
        "apple mobile device",
        "android",
    ]
    .iter()
    .any(|needle| combined.contains(needle))
    {
        return AdapterKind::UsbTethering;
    }
    if [
        "hyper-v",
        "vethernet",
        "vmware",
        "virtualbox",
        "npcap",
        "wan miniport",
        "virtual",
    ]
    .iter()
    .any(|needle| combined.contains(needle))
    {
        return AdapterKind::Virtual;
    }

    match if_type {
        IF_TYPE_ETHERNET_CSMACD => AdapterKind::Ethernet,
        IF_TYPE_IEEE80211 => AdapterKind::Wifi,
        IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => AdapterKind::Cellular,
        IF_TYPE_PPP => AdapterKind::Vpn,
        IF_TYPE_TUNNEL => AdapterKind::Tunnel,
        IF_TYPE_PROP_VIRTUAL => AdapterKind::Virtual,
        other => AdapterKind::Other(other),
    }
}

/// Resolves a user-supplied adapter selector to an [`AdapterInfo`].
///
/// Prefers stable GUID or `NET_LUID` matches. Alias and friendly-name fallbacks
/// are rejected if ambiguous so mutations never target the wrong adapter.
pub fn find_adapter<'a>(
    adapters: &'a [AdapterInfo],
    selector: &str,
) -> Result<&'a AdapterInfo, BackendError> {
    if let Some(found) = adapters
        .iter()
        .find(|adapter| adapter.id.matches_stable_selector(selector))
    {
        return Ok(found);
    }

    let trimmed = selector.trim();
    let alias_matches: Vec<&AdapterInfo> = adapters
        .iter()
        .filter(|adapter| adapter.interface_alias.eq_ignore_ascii_case(trimmed))
        .collect();
    if let Some(only) = single_unique_match(&alias_matches, "adapter", trimmed)? {
        return Ok(only);
    }

    let name_matches: Vec<&AdapterInfo> = adapters
        .iter()
        .filter(|adapter| adapter.friendly_name.eq_ignore_ascii_case(trimmed))
        .collect();
    if let Some(only) = single_unique_match(&name_matches, "adapter", trimmed)? {
        return Ok(only);
    }

    Err(BackendError::AdapterNotFound {
        selector: trimmed.to_owned(),
    })
}

fn single_unique_match<'a>(
    matches: &[&'a AdapterInfo],
    field: &'static str,
    selector: &str,
) -> Result<Option<&'a AdapterInfo>, BackendError> {
    match matches {
        [] => Ok(None),
        [only] => Ok(Some(*only)),
        many => {
            let ids: Vec<String> = many.iter().map(|a| a.id.to_string()).collect();
            Err(BackendError::InvalidInput {
                field,
                detail: format!(
                    "selector `{selector}` is ambiguous across {}; specify GUID or NET_LUID",
                    ids.join(", ")
                ),
            })
        }
    }
}

/// Selects the primary active uplink adapter for tray headers and link alerts.
pub fn select_primary_adapter(adapters: &[AdapterInfo]) -> Option<&AdapterInfo> {
    adapters
        .iter()
        .find(|a| !a.is_loopback() && a.status.is_up() && a.has_default_route)
        .or_else(|| {
            adapters.iter().find(|a| {
                !a.is_loopback()
                    && a.status.is_up()
                    && (!a.ipv4_addresses.is_empty() || !a.ipv6_addresses.is_empty())
            })
        })
        .or_else(|| adapters.iter().find(|a| !a.is_loopback()))
}

/// Renders a human-readable table of adapter states for `--status`.
pub fn format_status_table(adapters: &[AdapterInfo], include_loopback: bool) -> String {
    let visible: Vec<&AdapterInfo> = adapters
        .iter()
        .filter(|adapter| include_loopback || !adapter.is_loopback())
        .collect();
    if visible.is_empty() {
        return "No network adapters found.\n".to_owned();
    }

    let mut out = String::new();
    for adapter in visible {
        let primary_marker = if adapter.has_default_route { " *" } else { "" };
        let speed = format_link_speed(adapter.link_speed_bps());
        let mac = adapter.mac_address.as_deref().unwrap_or("-");
        let ips = format_ip_list(&adapter.ipv4_addresses, &adapter.ipv6_addresses);
        let gateways = format_addr_slice(&adapter.default_gateways);
        let dns = format_addr_slice(&adapter.dns_servers);
        let dhcp_label = if adapter.dhcp_v4_enabled {
            "DHCP"
        } else {
            "Static/Off"
        };

        out.push_str(&format!(
            "{name}{primary_marker} [{kind}] — {status} ({speed})\n",
            name = adapter.friendly_name,
            kind = adapter.kind,
            status = adapter.status,
        ));
        out.push_str(&format!(
            "  Alias: {} | Description: {}\n",
            adapter.interface_alias, adapter.description
        ));
        out.push_str(&format!(
            "  ID: {} | IfIndex: v4={} v6={} | MAC: {} | MTU: {}\n",
            adapter.id, adapter.id.if_index, adapter.id.ipv6_if_index, mac, adapter.mtu
        ));
        out.push_str(&format!("  IPs: {ips}\n"));
        out.push_str(&format!(
            "  Gateway: {gateways} | DNS: {dns} (IPv4 DHCP flag: {dhcp_label})\n"
        ));
    }
    out
}

fn format_ip_list(ipv4: &[Ipv4Addr], ipv6: &[Ipv6Addr]) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(ipv4.len().saturating_add(ipv6.len()));
    parts.extend(ipv4.iter().map(ToString::to_string));
    parts.extend(ipv6.iter().map(ToString::to_string));
    if parts.is_empty() {
        "-".to_owned()
    } else {
        parts.join(", ")
    }
}

fn format_addr_slice(addrs: &[IpAddr]) -> String {
    if addrs.is_empty() {
        "-".to_owned()
    } else {
        addrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn normalize_guid_accepts_braces_and_lowercases() {
        let normalized = normalize_guid("{550E8400-E29B-41D4-A716-446655440000}").unwrap();
        assert_eq!(normalized, "550e8400-e29b-41d4-a716-446655440000");
    }

    #[test]
    fn normalize_guid_rejects_malformed_values() {
        assert!(normalize_guid("not-a-guid").is_err());
        assert!(normalize_guid("550e8400-e29b-41d4-a716-44665544000g").is_err());
        assert!(normalize_guid("550e8400-e29b-41d4-a716-446655440000-extra").is_err());
    }

    #[test]
    fn adapter_id_compares_by_stable_id_not_name() {
        let a = AdapterId::new(42, "11111111-2222-3333-4444-555555555551", 1, 1).unwrap();
        let b = AdapterId::new(42, "{11111111-2222-3333-4444-555555555551}", 9, 9).unwrap();
        let c = AdapterId::new(43, "11111111-2222-3333-4444-555555555551", 1, 1).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.matches_stable_selector("0x2a"));
        assert!(a.matches_stable_selector("42"));
    }

    #[test]
    fn find_adapter_rejects_ambiguous_alias_and_friendly_name() {
        let mut adapters = DryRunBackend::with_mock_adapters().list_adapters().unwrap();
        let mut dup = adapters.first().cloned().unwrap();
        dup.id.luid = 0x9999;
        dup.id.guid = "99999999-2222-3333-4444-555555555559".to_owned();
        adapters.push(dup);

        // Both entries share alias and friendly name "Ethernet".
        let alias_err = find_adapter(&adapters, "Ethernet").unwrap_err();
        assert!(matches!(alias_err, BackendError::InvalidInput { .. }));

        // Give both entries distinct aliases while keeping the same friendly name.
        if let Some(first) = adapters.first_mut() {
            first.interface_alias = "AliasA".to_owned();
        }
        if let Some(last) = adapters.last_mut() {
            last.interface_alias = "AliasB".to_owned();
        }
        let name_err = find_adapter(&adapters, "Ethernet").unwrap_err();
        assert!(matches!(name_err, BackendError::InvalidInput { .. }));

        let exact = find_adapter(&adapters, "99999999-2222-3333-4444-555555555559").unwrap();
        assert_eq!(exact.id.luid, 0x9999);
    }

    #[test]
    fn dry_run_records_every_mutation_without_side_effects() {
        let backend = DryRunBackend::with_mock_adapters();
        let adapters = backend.list_adapters().unwrap();
        let eth = &adapters.first().unwrap().id;
        let usb = &adapters.get(2).unwrap().id;

        let profile = DnsProfile {
            name: "cloudflare".to_owned(),
            config: DnsConfig::Static {
                ipv4: vec![Ipv4Addr::new(1, 1, 1, 1)],
                ipv6: Vec::new(),
            },
            doh: DohSettings::default(),
            dot: DotSettings::default(),
        };
        backend.apply_dns(eth, &profile).unwrap();
        backend.flush_dns().unwrap();
        backend.enable_ics(eth, usb).unwrap();
        backend.disable_ics().unwrap();
        backend.reset_adapter(eth, 800, Some(15)).unwrap();

        let actions = backend.recorded_actions();
        assert_eq!(actions.len(), 5);
        assert!(matches!(
            actions.first(),
            Some(PlannedAction::ApplyDns { .. })
        ));
        assert!(matches!(actions.get(1), Some(PlannedAction::FlushDns)));
        assert!(matches!(
            actions.get(2),
            Some(PlannedAction::EnableIcs { .. })
        ));
        assert!(matches!(
            actions.get(3),
            Some(PlannedAction::DisableIcs { .. })
        ));
        assert!(matches!(
            actions.get(4),
            Some(PlannedAction::ResetAdapter {
                carries_default_route: true,
                revert_timeout_secs: Some(15),
                ..
            })
        ));
    }

    #[test]
    fn dry_run_rejects_identical_ics_adapters() {
        let backend = DryRunBackend::with_mock_adapters();
        let adapters = backend.list_adapters().unwrap();
        let eth = &adapters.first().unwrap().id;
        let err = backend.enable_ics(eth, eth).unwrap_err();
        assert!(matches!(err, BackendError::InvalidInput { .. }));
    }

    #[test]
    fn debouncer_coalesces_burst_and_respects_max_wait() {
        let base = Instant::now();
        let mut debouncer = EventDebouncer::new(Duration::from_millis(300));
        let make_ev = |if_index| NetworkChangeEvent::InterfaceChange {
            luid: 1,
            if_index,
            family: IpFamily::Ipv4,
            connected: true,
            kind: LinkChangeKind::Modified,
        };

        debouncer.push(make_ev(1), base);
        assert!(
            debouncer
                .poll_ready(base + Duration::from_millis(200))
                .is_none()
        );

        // Extends trailing deadline past initial 300ms window.
        debouncer.push(make_ev(2), base + Duration::from_millis(200));
        assert!(
            debouncer
                .poll_ready(base + Duration::from_millis(450))
                .is_none()
        );

        // Continuous events eventually hit the 3x (900ms) cap.
        debouncer.push(make_ev(3), base + Duration::from_millis(450));
        debouncer.push(make_ev(4), base + Duration::from_millis(700));
        let flushed = debouncer
            .poll_ready(base + Duration::from_millis(900))
            .unwrap();
        assert_eq!(flushed.len(), 4);
        assert!(debouncer.is_empty());
    }

    #[test]
    fn win32_access_denied_maps_to_actionable_error() {
        let err = BackendError::from_win32("SetInterfaceDnsSettings", "eth0", 5, "denied");
        assert!(matches!(err, BackendError::AccessDenied { .. }));
        assert!(err.to_string().contains("Administrator privileges"));
    }

    #[test]
    fn formatters_and_classifier_handle_edge_cases() {
        assert_eq!(format_link_speed(None), "N/A");
        assert_eq!(format_link_speed(Some(0)), "N/A");
        assert_eq!(format_link_speed(Some(1_000_000_000)), "1.0 Gbps");
        assert_eq!(format_link_speed(Some(100_000_000)), "100.0 Mbps");
        assert_eq!(format_mac(&[0, 0, 0, 0, 0, 0]), None);
        assert_eq!(format_mac(&[0x0a, 0xbc, 0x01]), Some("0A:BC:01".to_owned()));
        assert_eq!(
            classify_adapter_kind(6, "Remote NDIS Compatible Device", "Ethernet 2"),
            AdapterKind::UsbTethering
        );
        assert_eq!(
            classify_adapter_kind(53, "WireGuard Tunnel", "wg0"),
            AdapterKind::Vpn
        );
        assert_eq!(
            classify_adapter_kind(24, "Software Loopback", "Loopback Pseudo-Interface 1"),
            AdapterKind::Loopback
        );
    }

    #[test]
    fn example_config_is_valid_toml() {
        let raw = include_str!("../config.example.toml");
        let parsed: toml::Value = toml::from_str(raw).expect("config.example.toml must parse");
        assert!(parsed.get("general").is_some());
        assert!(parsed.get("profiles").is_some());
    }
}
