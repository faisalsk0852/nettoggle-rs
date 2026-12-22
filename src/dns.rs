//! Win32 DNS settings controller and resolver cache flush wrapper.
//!
//! Uses `GetInterfaceDnsSettings`, `SetInterfaceDnsSettings`, and RAII
//! `FreeInterfaceDnsSettings` from `iphlpapi.dll`, plus dynamic lookup of
//! `DnsFlushResolverCache` from `dnsapi.dll`.

use std::mem::transmute;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

use windows::Win32::Foundation::{ERROR_NOT_FOUND, FreeLibrary, GetLastError, HMODULE, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6,
    DNS_SETTING_NAMESERVER, FreeInterfaceDnsSettings, GetInterfaceDnsSettings,
    SetInterfaceDnsSettings,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::core::{GUID, PCSTR, PCWSTR, PWSTR};

use crate::adapters::{Win32AdapterBackend, pwstr_to_string, str_to_utf16_nul};
use crate::traits::{
    AdapterDnsConfig, AdapterId, AdapterInfo, BackendError, DnsFamilyConfig, DnsProfile, IcsState,
    NetworkBackend,
};

/// Win32 `ERROR_FILE_NOT_FOUND` (sometimes returned when an IPv6 stack binding is absent).
const WIN32_ERROR_FILE_NOT_FOUND: u32 = 2;
/// Maximum wide characters scanned when reading `DNS_INTERFACE_SETTINGS::NameServer`.
const MAX_NAMESERVER_UNITS: usize = 4096;

/// Live Windows backend combining Phase 1 adapter inspection and Phase 2 DNS control.
///
/// ICS operations remain delegated to [`BackendError::NotImplemented`] until Phase 3.
#[derive(Debug, Default)]
pub struct Win32DnsBackend {
    adapters: Win32AdapterBackend,
}

impl Win32DnsBackend {
    /// Creates a new live Windows backend supporting adapter inspection and DNS control.
    pub const fn new() -> Self {
        Self {
            adapters: Win32AdapterBackend::new(),
        }
    }
}

impl NetworkBackend for Win32DnsBackend {
    fn list_adapters(&self) -> Result<Vec<AdapterInfo>, BackendError> {
        self.adapters.list_adapters()
    }

    fn get_ics_state(&self) -> Result<IcsState, BackendError> {
        self.adapters.get_ics_state()
    }

    fn get_adapter_dns_config(
        &self,
        adapter: &AdapterId,
    ) -> Result<AdapterDnsConfig, BackendError> {
        get_interface_dns_config(adapter)
    }

    fn apply_adapter_dns_config(
        &self,
        adapter: &AdapterId,
        config: &AdapterDnsConfig,
    ) -> Result<(), BackendError> {
        let previous = get_interface_dns_config(adapter)?;
        set_interface_dns_config(adapter, config, Some(&previous))
    }

    fn apply_dns(&self, adapter: &AdapterId, profile: &DnsProfile) -> Result<(), BackendError> {
        let adapters = self.adapters.list_adapters()?;
        let info = adapters
            .iter()
            .find(|item| &item.id == adapter)
            .ok_or_else(|| BackendError::AdapterNotFound {
                selector: adapter.to_string(),
            })?;
        let previous = get_interface_dns_config(adapter)?;
        let target = AdapterDnsConfig::from_profile_config(&profile.config, info.ipv6_enabled);
        tracing::info!(
            adapter = %info.friendly_name,
            luid = format_args!("{:#018x}", adapter.luid),
            guid = %adapter.guid,
            profile = %profile.name,
            previous = ?previous,
            target = ?target,
            "applying DNS profile"
        );
        set_interface_dns_config(adapter, &target, Some(&previous))
    }

    fn flush_dns(&self) -> Result<(), BackendError> {
        flush_dns_cache()
    }

    fn enable_ics(
        &self,
        public_adapter: &AdapterId,
        private_adapter: &AdapterId,
    ) -> Result<(), BackendError> {
        self.adapters.enable_ics(public_adapter, private_adapter)
    }

    fn disable_ics(&self) -> Result<(), BackendError> {
        self.adapters.disable_ics()
    }

    fn reset_adapter(
        &self,
        adapter: &AdapterId,
        revert_timeout_secs: Option<u64>,
    ) -> Result<(), BackendError> {
        self.adapters.reset_adapter(adapter, revert_timeout_secs)
    }
}

/// RAII wrapper around `DNS_INTERFACE_SETTINGS` populated by `GetInterfaceDnsSettings`.
///
/// Must **never** wrap a struct whose string pointers point to Rust-allocated buffers.
struct DnsSettingsGuard(DNS_INTERFACE_SETTINGS);

impl DnsSettingsGuard {
    fn new(flags: u64) -> Self {
        Self(DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: flags,
            Domain: PWSTR::null(),
            NameServer: PWSTR::null(),
            SearchList: PWSTR::null(),
            RegistrationEnabled: 0,
            RegisterAdapterName: 0,
            EnableLLMNR: 0,
            QueryAdapterName: 0,
            ProfileNameServer: PWSTR::null(),
        })
    }
}

impl Drop for DnsSettingsGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was populated solely by `GetInterfaceDnsSettings` and is
        // released once via `FreeInterfaceDnsSettings`.
        unsafe {
            FreeInterfaceDnsSettings(&mut self.0);
        }
    }
}

/// RAII guard for dynamically loaded DLL handles returned by `LoadLibraryW`.
struct LibraryGuard(HMODULE);

impl Drop for LibraryGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: `self.0` was obtained from `LoadLibraryW` and is freed exactly once.
            if let Err(err) = unsafe { FreeLibrary(self.0) } {
                tracing::warn!(error = %err, "FreeLibrary failed for dnsapi.dll");
            }
            self.0 = HMODULE(ptr::null_mut());
        }
    }
}

/// Reads the exact IPv4 and IPv6 DNS settings (`Dhcp`, `Static`, or `Unavailable`) for `adapter`.
pub fn get_interface_dns_config(adapter: &AdapterId) -> Result<AdapterDnsConfig, BackendError> {
    let guid = parse_guid_to_win32(&adapter.guid)?;
    let ipv4 = query_ipv4_dns(guid, adapter)?;
    let ipv6 = query_ipv6_dns(guid, adapter)?;
    Ok(AdapterDnsConfig { ipv4, ipv6 })
}

fn query_ipv4_dns(
    guid: GUID,
    adapter: &AdapterId,
) -> Result<DnsFamilyConfig<Ipv4Addr>, BackendError> {
    match query_raw_nameservers(guid, adapter, u64::from(DNS_SETTING_NAMESERVER), "IPv4") {
        Ok(raw) => {
            let addrs = parse_ipv4_nameservers(&raw)?;
            if addrs.is_empty() {
                Ok(DnsFamilyConfig::Dhcp)
            } else {
                Ok(DnsFamilyConfig::Static { servers: addrs })
            }
        }
        Err(err) if is_missing_stack_error(&err) => Ok(DnsFamilyConfig::Unavailable),
        Err(err) => Err(err),
    }
}

fn query_ipv6_dns(
    guid: GUID,
    adapter: &AdapterId,
) -> Result<DnsFamilyConfig<Ipv6Addr>, BackendError> {
    let flags = u64::from(DNS_SETTING_NAMESERVER | DNS_SETTING_IPV6);
    match query_raw_nameservers(guid, adapter, flags, "IPv6") {
        Ok(raw) => {
            let addrs = parse_ipv6_nameservers(&raw)?;
            if addrs.is_empty() {
                Ok(DnsFamilyConfig::Dhcp)
            } else {
                Ok(DnsFamilyConfig::Static { servers: addrs })
            }
        }
        Err(err) if is_missing_stack_error(&err) => Ok(DnsFamilyConfig::Unavailable),
        Err(err) => Err(err),
    }
}

fn query_raw_nameservers(
    guid: GUID,
    adapter: &AdapterId,
    flags: u64,
    family_label: &'static str,
) -> Result<String, BackendError> {
    let mut guard = DnsSettingsGuard::new(flags);
    // SAFETY: `guard.0` is initialized with `DNS_INTERFACE_SETTINGS_VERSION1` and the
    // requested `Flags`, and `FreeInterfaceDnsSettings` runs in `Drop` on all exit paths.
    let status = unsafe { GetInterfaceDnsSettings(guid, &mut guard.0) };
    if status != NO_ERROR {
        return Err(BackendError::from_win32(
            "GetInterfaceDnsSettings",
            format!("{adapter} ({family_label})"),
            status.0,
            "failed to query per-interface DNS settings",
        ));
    }

    // SAFETY: `NameServer` is either null or a NUL-terminated wide string allocated by Windows.
    unsafe { pwstr_to_string(guard.0.NameServer, MAX_NAMESERVER_UNITS, "NameServer") }
}

/// Applies `target` IPv4 and IPv6 DNS settings to `adapter`.
///
/// If IPv4 succeeds and IPv6 fails with a hard error (other than a missing IPv6 stack),
/// and `rollback_on_partial_failure` is provided, IPv4 is reverted to its prior state.
pub fn set_interface_dns_config(
    adapter: &AdapterId,
    target: &AdapterDnsConfig,
    rollback_on_partial_failure: Option<&AdapterDnsConfig>,
) -> Result<(), BackendError> {
    let guid = parse_guid_to_win32(&adapter.guid)?;

    let mut applied_ipv4 = false;
    match &target.ipv4 {
        DnsFamilyConfig::Dhcp => {
            apply_raw_nameservers(guid, adapter, u64::from(DNS_SETTING_NAMESERVER), "", "IPv4")?;
            applied_ipv4 = true;
        }
        DnsFamilyConfig::Static { servers } => {
            let formatted = format_ipv4_list(servers);
            apply_raw_nameservers(
                guid,
                adapter,
                u64::from(DNS_SETTING_NAMESERVER),
                &formatted,
                "IPv4",
            )?;
            applied_ipv4 = true;
        }
        DnsFamilyConfig::Unavailable => {
            tracing::debug!(
                adapter = %adapter,
                "skipping IPv4 DNS update because IPv4 stack is marked unavailable"
            );
        }
    }

    let ipv6_flags = u64::from(DNS_SETTING_NAMESERVER | DNS_SETTING_IPV6);
    let ipv6_result = match &target.ipv6 {
        DnsFamilyConfig::Dhcp => apply_raw_nameservers(guid, adapter, ipv6_flags, "", "IPv6"),
        DnsFamilyConfig::Static { servers } => {
            let formatted = format_ipv6_list(servers);
            apply_raw_nameservers(guid, adapter, ipv6_flags, &formatted, "IPv6")
        }
        DnsFamilyConfig::Unavailable => {
            tracing::debug!(
                adapter = %adapter,
                "adapter lacks IPv6; skipping IPv6 DNS update"
            );
            Ok(())
        }
    };

    if let Err(err) = ipv6_result {
        if is_missing_stack_error(&err) {
            tracing::warn!(
                adapter = %adapter,
                error = %err,
                "IPv6 stack unavailable on interface; keeping IPv4 DNS update"
            );
            return Ok(());
        }
        if applied_ipv4 && let Some(previous) = rollback_on_partial_failure {
            attempt_ipv4_rollback(guid, adapter, &previous.ipv4);
        }
        return Err(err);
    }

    Ok(())
}

fn attempt_ipv4_rollback(guid: GUID, adapter: &AdapterId, previous: &DnsFamilyConfig<Ipv4Addr>) {
    let result = match previous {
        DnsFamilyConfig::Dhcp => {
            apply_raw_nameservers(guid, adapter, u64::from(DNS_SETTING_NAMESERVER), "", "IPv4")
        }
        DnsFamilyConfig::Static { servers } => {
            let formatted = format_ipv4_list(servers);
            apply_raw_nameservers(
                guid,
                adapter,
                u64::from(DNS_SETTING_NAMESERVER),
                &formatted,
                "IPv4",
            )
        }
        DnsFamilyConfig::Unavailable => Ok(()),
    };
    match result {
        Ok(()) => tracing::warn!(
            adapter = %adapter,
            "rolled back IPv4 DNS settings after IPv6 update failed"
        ),
        Err(rollback_err) => tracing::error!(
            adapter = %adapter,
            error = %rollback_err,
            "failed to roll back IPv4 DNS settings after IPv6 update failed"
        ),
    }
}

fn apply_raw_nameservers(
    guid: GUID,
    adapter: &AdapterId,
    flags: u64,
    nameservers: &str,
    family_label: &'static str,
) -> Result<(), BackendError> {
    let mut wide = str_to_utf16_nul(nameservers, "NameServer")?;
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: flags,
        Domain: PWSTR::null(),
        NameServer: PWSTR(wide.as_mut_ptr()),
        SearchList: PWSTR::null(),
        RegistrationEnabled: 0,
        RegisterAdapterName: 0,
        EnableLLMNR: 0,
        QueryAdapterName: 0,
        ProfileNameServer: PWSTR::null(),
    };

    // SAFETY: `settings` and `wide` live for the entire synchronous Win32 call;
    // `settings` is not wrapped in `DnsSettingsGuard` because `wide` is Rust-owned.
    let status = unsafe { SetInterfaceDnsSettings(guid, &settings) };
    if status != NO_ERROR {
        return Err(BackendError::from_win32(
            "SetInterfaceDnsSettings",
            format!("{adapter} ({family_label})"),
            status.0,
            "failed to apply per-interface DNS settings",
        ));
    }
    Ok(())
}

/// Flushes the Windows DNS resolver cache by dynamically resolving `DnsFlushResolverCache`
/// from `dnsapi.dll`.
pub fn flush_dns_cache() -> Result<(), BackendError> {
    let dll_name = str_to_utf16_nul("dnsapi.dll", "dll_name")?;
    // SAFETY: `dll_name` is a valid NUL-terminated UTF-16 string.
    let module = unsafe { LoadLibraryW(PCWSTR::from_raw(dll_name.as_ptr())) }.map_err(|err| {
        let code = u32::try_from(err.code().0).unwrap_or(0);
        BackendError::from_win32("LoadLibraryW", "dnsapi.dll", code, err.message())
    })?;
    let _guard = LibraryGuard(module);

    // SAFETY: `module` is held alive by `_guard`; C-string literal is NUL-terminated.
    let proc_addr = unsafe {
        GetProcAddress(
            module,
            PCSTR::from_raw(c"DnsFlushResolverCache".as_ptr().cast::<u8>()),
        )
    };
    let Some(symbol) = proc_addr else {
        // SAFETY: `GetLastError` retrieves the calling thread's last Win32 error code.
        let code = unsafe { GetLastError().0 };
        return Err(BackendError::from_win32(
            "GetProcAddress",
            "dnsapi.dll!DnsFlushResolverCache",
            code,
            "DnsFlushResolverCache export not found in dnsapi.dll",
        ));
    };

    // SAFETY: `DnsFlushResolverCache` in `dnsapi.dll` has ABI `BOOL WINAPI (void)`
    // (`extern "system" fn() -> i32`).
    let flush_fn: unsafe extern "system" fn() -> i32 = unsafe { transmute(symbol) };
    let ok = unsafe { flush_fn() };
    if ok == 0 {
        // SAFETY: Retrieves error context immediately after failing Win32 call.
        let code = unsafe { GetLastError().0 };
        return Err(BackendError::from_win32(
            "DnsFlushResolverCache",
            "resolver cache",
            code,
            "dnsapi.dll returned FALSE",
        ));
    }

    tracing::info!("flushed Windows DNS resolver cache");
    Ok(())
}

/// Converts a canonical GUID string (with or without braces) into a [`windows::core::GUID`].
pub fn parse_guid_to_win32(guid: &str) -> Result<GUID, BackendError> {
    let normalized = crate::traits::normalize_guid(guid)?;
    let mut parts = normalized.split('-');
    let d1 = parse_hex_u32(parts.next(), guid)?;
    let d2 = parse_hex_u16(parts.next(), guid)?;
    let d3 = parse_hex_u16(parts.next(), guid)?;
    let d4_hi = parse_hex_u16(parts.next(), guid)?;
    let d4_lo = parse_hex_u64(parts.next(), guid)?;

    let hi_bytes = d4_hi.to_be_bytes();
    let lo_bytes = d4_lo.to_be_bytes();
    let [_, _, b2, b3, b4, b5, b6, b7] = lo_bytes;
    let [b0, b1] = hi_bytes;

    Ok(GUID {
        data1: d1,
        data2: d2,
        data3: d3,
        data4: [b0, b1, b2, b3, b4, b5, b6, b7],
    })
}

fn parse_hex_u32(part: Option<&str>, full: &str) -> Result<u32, BackendError> {
    let s = part.ok_or_else(|| BackendError::InvalidInput {
        field: "guid",
        detail: format!("missing data1 segment in `{full}`"),
    })?;
    u32::from_str_radix(s, 16).map_err(|_| BackendError::InvalidInput {
        field: "guid",
        detail: format!("invalid hex segment `{s}` in `{full}`"),
    })
}

fn parse_hex_u16(part: Option<&str>, full: &str) -> Result<u16, BackendError> {
    let s = part.ok_or_else(|| BackendError::InvalidInput {
        field: "guid",
        detail: format!("missing u16 segment in `{full}`"),
    })?;
    u16::from_str_radix(s, 16).map_err(|_| BackendError::InvalidInput {
        field: "guid",
        detail: format!("invalid hex segment `{s}` in `{full}`"),
    })
}

fn parse_hex_u64(part: Option<&str>, full: &str) -> Result<u64, BackendError> {
    let s = part.ok_or_else(|| BackendError::InvalidInput {
        field: "guid",
        detail: format!("missing data4 segment in `{full}`"),
    })?;
    u64::from_str_radix(s, 16).map_err(|_| BackendError::InvalidInput {
        field: "guid",
        detail: format!("invalid hex segment `{s}` in `{full}`"),
    })
}

fn is_missing_stack_error(err: &BackendError) -> bool {
    matches!(
        err,
        BackendError::Win32 { code, .. }
            if *code == ERROR_NOT_FOUND.0 || *code == WIN32_ERROR_FILE_NOT_FOUND
    )
}

/// Parses a comma- or whitespace-delimited `NameServer` string into IPv4 addresses.
pub fn parse_ipv4_nameservers(raw: &str) -> Result<Vec<Ipv4Addr>, BackendError> {
    let mut out = Vec::new();
    for token in split_nameserver_tokens(raw) {
        let addr = token
            .parse::<IpAddr>()
            .map_err(|_| BackendError::InvalidInput {
                field: "NameServer",
                detail: format!("invalid DNS IP address `{token}`"),
            })?;
        match addr {
            IpAddr::V4(v4) => {
                if !out.contains(&v4) {
                    out.push(v4);
                }
            }
            IpAddr::V6(v6) => {
                return Err(BackendError::InvalidInput {
                    field: "NameServer",
                    detail: format!("unexpected IPv6 address `{v6}` in IPv4 NameServer list"),
                });
            }
        }
    }
    Ok(out)
}

/// Parses a comma- or whitespace-delimited `NameServer` string into IPv6 addresses.
pub fn parse_ipv6_nameservers(raw: &str) -> Result<Vec<Ipv6Addr>, BackendError> {
    let mut out = Vec::new();
    for token in split_nameserver_tokens(raw) {
        let addr = token
            .parse::<IpAddr>()
            .map_err(|_| BackendError::InvalidInput {
                field: "NameServer",
                detail: format!("invalid DNS IP address `{token}`"),
            })?;
        match addr {
            IpAddr::V6(v6) => {
                if !out.contains(&v6) {
                    out.push(v6);
                }
            }
            IpAddr::V4(v4) => {
                return Err(BackendError::InvalidInput {
                    field: "NameServer",
                    detail: format!("unexpected IPv4 address `{v4}` in IPv6 NameServer list"),
                });
            }
        }
    }
    Ok(out)
}

fn split_nameserver_tokens(raw: &str) -> impl Iterator<Item = &str> {
    raw.split([',', ' ', '\t', '\r', '\n'])
        .map(str::trim)
        .filter(|token| !token.is_empty())
}

fn format_ipv4_list(servers: &[Ipv4Addr]) -> String {
    servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn format_ipv6_list(servers: &[Ipv6Addr]) -> String {
    servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::traits::format_guid;

    #[test]
    fn guid_roundtrip_matches_canonical_form() {
        let input = "{0DDA9E05-4B65-4A89-8706-7A5618ECC556}";
        let win_guid = parse_guid_to_win32(input).unwrap();
        let back = format_guid(
            win_guid.data1,
            win_guid.data2,
            win_guid.data3,
            win_guid.data4,
        );
        assert_eq!(back, "0dda9e05-4b65-4a89-8706-7a5618ecc556");
    }

    #[test]
    fn parse_nameservers_handles_delimiters_and_deduplicates() {
        assert!(parse_ipv4_nameservers("").unwrap().is_empty());
        assert!(parse_ipv4_nameservers("  , \t ").unwrap().is_empty());
        assert_eq!(
            parse_ipv4_nameservers("1.1.1.1, 1.0.0.1 1.1.1.1").unwrap(),
            vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)]
        );
        assert_eq!(
            parse_ipv6_nameservers("2606:4700:4700::1111,2606:4700:4700::1001").unwrap(),
            vec![
                Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
                Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001),
            ]
        );
        assert!(parse_ipv4_nameservers("2606:4700:4700::1111").is_err());
        assert!(parse_ipv6_nameservers("1.1.1.1").is_err());
    }

    #[test]
    fn format_lists_use_comma_delimiter() {
        assert_eq!(
            format_ipv4_list(&[Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(149, 112, 112, 112)]),
            "9.9.9.9,149.112.112.112"
        );
        assert_eq!(
            format_ipv6_list(&[Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe)]),
            "2620:fe::fe"
        );
    }
}
