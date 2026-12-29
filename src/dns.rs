//! Win32 DNS settings controller and resolver cache flush wrapper.
//!
//! Uses `GetInterfaceDnsSettings`, `SetInterfaceDnsSettings`, and RAII
//! `FreeInterfaceDnsSettings` from `iphlpapi.dll`, plus dynamic lookup of
//! `DnsFlushResolverCache` from `dnsapi.dll`.

use std::mem::transmute;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::ptr;

use windows::Win32::Foundation::{ERROR_NOT_FOUND, FreeLibrary, GetLastError, HMODULE, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    DNS_DOH_SERVER_SETTINGS, DNS_DOH_SERVER_SETTINGS_ENABLE, DNS_DOH_SERVER_SETTINGS_ENABLE_AUTO,
    DNS_DOH_SERVER_SETTINGS_FALLBACK_TO_UDP, DNS_INTERFACE_SETTINGS,
    DNS_INTERFACE_SETTINGS_VERSION1, DNS_INTERFACE_SETTINGS_VERSION3, DNS_INTERFACE_SETTINGS3,
    DNS_SERVER_PROPERTY, DNS_SERVER_PROPERTY_TYPES, DNS_SERVER_PROPERTY_VERSION1, DNS_SETTING_DOH,
    DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER, DnsServerDohProperty, FreeInterfaceDnsSettings,
    GetInterfaceDnsSettings, SetInterfaceDnsSettings,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows::core::{GUID, PCSTR, PCWSTR, PWSTR};

use crate::adapters::{Win32AdapterBackend, pwstr_to_string, str_to_utf16_nul};
use crate::config::normalize_dot_host;
use crate::dns_ping::{BootstrapOutcome, DEFAULT_BOOTSTRAP_TIMEOUT, preflight_bootstrap_check};
use crate::traits::{
    AdapterDnsConfig, AdapterId, AdapterInfo, BackendError, DnsFamilyConfig, DnsProfile, DohMode,
    DohSettings, DotMode, DotSettings, IcsState, NetworkBackend,
};

/// Windows `CREATE_NO_WINDOW` flag so `netsh` never flashes a console window.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Minimum Windows build exposing `netsh dnsclient` DoT (`dothost=`) support (Windows 11 24H2).
pub const MIN_DOT_WINDOWS_BUILD: u32 = 26_100;

/// Win32 `ERROR_FILE_NOT_FOUND` (sometimes returned when an IPv6 stack binding is absent).
const WIN32_ERROR_FILE_NOT_FOUND: u32 = 2;
/// Win32 `ERROR_NOT_SUPPORTED` / `ERROR_INVALID_PARAMETER` used to detect pre-DoH Windows builds.
const WIN32_ERROR_NOT_SUPPORTED: u32 = 50;
const WIN32_ERROR_INVALID_PARAMETER: u32 = 87;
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
        let target = AdapterDnsConfig::from_profile_with_encryption(
            &profile.config,
            info.ipv6_enabled,
            &profile.doh,
            &profile.dot,
        );
        tracing::info!(
            adapter = %info.friendly_name,
            luid = format_args!("{:#018x}", adapter.luid),
            guid = %adapter.guid,
            profile = %profile.name,
            previous = ?previous,
            target = ?target,
            "applying DNS profile"
        );
        if target.doh.mode == DohMode::Strict {
            let mut bootstrap_servers = Vec::new();
            if let DnsFamilyConfig::Static { servers } = &target.ipv4 {
                bootstrap_servers.extend(servers.iter().copied().map(IpAddr::V4));
            }
            if let DnsFamilyConfig::Static { servers } = &target.ipv6 {
                bootstrap_servers.extend(servers.iter().copied().map(IpAddr::V6));
            }
            match preflight_bootstrap_check(&bootstrap_servers, DEFAULT_BOOTSTRAP_TIMEOUT) {
                BootstrapOutcome::DirectDnsReachable => {
                    tracing::debug!(
                        profile = %profile.name,
                        "Strict DoH bootstrap pre-flight: direct UDP/53 reachable"
                    );
                }
                BootstrapOutcome::HttpsPortReachableOnly => {
                    tracing::warn!(
                        profile = %profile.name,
                        "Strict DoH bootstrap pre-flight: UDP/53 did not reply, but TCP/443 is reachable; proceeding with DoH"
                    );
                }
                BootstrapOutcome::Unreachable => {
                    return Err(BackendError::InvalidInput {
                        field: "doh_bootstrap",
                        detail: format!(
                            "None of the target resolver IPs for `{}` answered UDP/53 or TCP/443. Windows resolves the DoH hostname via the current resolver before switching — verify connectivity or pick a reachable resolver.",
                            profile.name
                        ),
                    });
                }
            }
        }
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
        restart_wait_ms: u64,
        revert_timeout_secs: Option<u64>,
    ) -> Result<(), BackendError> {
        self.adapters
            .reset_adapter(adapter, restart_wait_ms, revert_timeout_secs)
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

/// Reads the exact IPv4, IPv6, and (on Windows 11+) DoH DNS settings for `adapter`.
pub fn get_interface_dns_config(adapter: &AdapterId) -> Result<AdapterDnsConfig, BackendError> {
    let guid = parse_guid_to_win32(&adapter.guid)?;
    let ipv4 = query_ipv4_dns(guid, adapter)?;
    let ipv6 = query_ipv6_dns(guid, adapter)?;
    let doh = query_doh_settings(guid);
    Ok(AdapterDnsConfig {
        ipv4,
        ipv6,
        doh,
        dot: DotSettings::default(),
    })
}

/// RAII guard for `DNS_INTERFACE_SETTINGS3` populated by `GetInterfaceDnsSettings`.
struct DnsSettings3Guard(DNS_INTERFACE_SETTINGS3);

impl Drop for DnsSettings3Guard {
    fn drop(&mut self) {
        // SAFETY: `self.0` shares the versioned header expected by `FreeInterfaceDnsSettings`.
        unsafe {
            FreeInterfaceDnsSettings((&mut self.0 as *mut DNS_INTERFACE_SETTINGS3).cast());
        }
    }
}

fn query_doh_settings(guid: GUID) -> DohSettings {
    let mut guard = DnsSettings3Guard(DNS_INTERFACE_SETTINGS3 {
        Version: DNS_INTERFACE_SETTINGS_VERSION3,
        Flags: u64::from(DNS_SETTING_NAMESERVER | DNS_SETTING_DOH),
        ..DNS_INTERFACE_SETTINGS3::default()
    });
    // SAFETY: `guard.0` starts with `Version = 3` and is freed by `DnsSettings3Guard::drop`.
    let status = unsafe {
        GetInterfaceDnsSettings(
            guid,
            (&mut guard.0 as *mut DNS_INTERFACE_SETTINGS3).cast::<DNS_INTERFACE_SETTINGS>(),
        )
    };
    if status != NO_ERROR || guard.0.cServerProperties == 0 || guard.0.ServerProperties.is_null() {
        return DohSettings::default();
    }

    // SAFETY: `cServerProperties` and `ServerProperties` were populated by Windows.
    let props = unsafe {
        std::slice::from_raw_parts(guard.0.ServerProperties, guard.0.cServerProperties as usize)
    };
    for prop in props {
        if prop.Type != DnsServerDohProperty {
            continue;
        }
        // SAFETY: `prop.Type == DnsServerDohProperty` guarantees `DohSettings` is active.
        let doh_ptr = unsafe { prop.Property.DohSettings };
        if doh_ptr.is_null() {
            continue;
        }
        // SAFETY: `doh_ptr` is non-null and alive while `guard` is in scope.
        let raw_doh = unsafe { &*doh_ptr };
        let mode = doh_mode_from_flags(raw_doh.Flags);
        let template =
            unsafe { pwstr_to_string(raw_doh.Template, MAX_NAMESERVER_UNITS, "Template") }
                .ok()
                .filter(|s| !s.is_empty());
        if mode != DohMode::Off || template.is_some() {
            return DohSettings { mode, template };
        }
    }
    DohSettings::default()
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
            apply_nameservers_with_doh(
                guid,
                adapter,
                u64::from(DNS_SETTING_NAMESERVER),
                &formatted,
                servers.len(),
                &target.doh,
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
            apply_nameservers_with_doh(
                guid,
                adapter,
                ipv6_flags,
                &formatted,
                servers.len(),
                &target.doh,
                "IPv6",
            )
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

    if target.dot.mode != DotMode::Off {
        let mut servers: Vec<IpAddr> = Vec::new();
        if let DnsFamilyConfig::Static { servers: v4 } = &target.ipv4 {
            servers.extend(v4.iter().copied().map(IpAddr::V4));
        }
        if let DnsFamilyConfig::Static { servers: v6 } = &target.ipv6 {
            servers.extend(v6.iter().copied().map(IpAddr::V6));
        }
        apply_dot_settings(adapter, &servers, &target.dot)?;
    }

    Ok(())
}

/// Returns `true` when the OS build and `netsh dnsclient add encryption ?` support `dothost=`.
pub fn is_dot_supported(build_number: u32, add_encryption_help: &str) -> bool {
    build_number >= MIN_DOT_WINDOWS_BUILD
        && add_encryption_help.to_ascii_lowercase().contains("dothost")
}

/// Builds discrete arguments to enable DoT globally via `netsh dnsclient`.
pub const fn build_dot_global_args() -> [&'static str; 4] {
    ["dnsclient", "add", "global", "dot=yes"]
}

/// Builds discrete arguments for `netsh dnsclient <add|set> encryption` with DoT parameters.
pub fn build_dot_encryption_args(
    verb: &str,
    server: IpAddr,
    dot_host: &str,
    mode: DotMode,
) -> Result<Vec<String>, BackendError> {
    if !matches!(verb, "add" | "set") {
        return Err(BackendError::InvalidInput {
            field: "netsh_verb",
            detail: format!("unsupported netsh verb `{verb}`"),
        });
    }
    let normalized_host =
        normalize_dot_host(dot_host).map_err(|err| BackendError::InvalidInput {
            field: "dot_host",
            detail: err.to_string(),
        })?;
    let (autoupgrade, udpfallback) = match mode {
        DotMode::Off => ("no", "yes"),
        DotMode::Auto => ("yes", "yes"),
        DotMode::AutoFallback => ("yes", "yes"),
        DotMode::Strict => ("yes", "no"),
    };
    Ok(vec![
        "dnsclient".to_owned(),
        verb.to_owned(),
        "encryption".to_owned(),
        format!("server={server}"),
        format!("dothost={normalized_host}"),
        format!("autoupgrade={autoupgrade}"),
        format!("udpfallback={udpfallback}"),
    ])
}

/// Builds discrete arguments for `netsh dnsclient delete encryption` for a DoT mapping.
pub fn build_dot_delete_args(server: IpAddr) -> Vec<String> {
    vec![
        "dnsclient".to_owned(),
        "delete".to_owned(),
        "encryption".to_owned(),
        format!("server={server}"),
        "protocol=dot".to_owned(),
    ]
}

fn windows_build_number() -> Option<u32> {
    let subkey = str_to_utf16_nul(
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        "reg_subkey",
    )
    .ok()?;
    let value = str_to_utf16_nul("CurrentBuildNumber", "reg_value").ok()?;
    let mut buf = [0u16; 32];
    let mut byte_len = u32::try_from(size_of_val(&buf)).ok()?;
    // SAFETY: Reads a short REG_SZ build string from `HKLM` into stack buffer `buf`.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR::from_raw(subkey.as_ptr()),
            PCWSTR::from_raw(value.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut byte_len),
        )
    };
    if status != NO_ERROR {
        return None;
    }
    let units = (byte_len as usize / 2).min(buf.len());
    let text = String::from_utf16_lossy(buf.get(..units)?);
    text.trim_end_matches('\0').trim().parse::<u32>().ok()
}

fn run_netsh(args: &[String]) -> Result<String, String> {
    let output = Command::new("netsh")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|err| format!("failed to launch netsh: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if output.status.success() {
        Ok(stdout)
    } else {
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        Err(format!("netsh exited with {}: {detail}", output.status))
    }
}

fn apply_dot_settings(
    adapter: &AdapterId,
    servers: &[IpAddr],
    dot: &DotSettings,
) -> Result<(), BackendError> {
    if dot.mode == DotMode::Off || servers.is_empty() {
        return Ok(());
    }

    let build = windows_build_number().unwrap_or(0);
    let help = Command::new("netsh")
        .args(["dnsclient", "add", "encryption", "?"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    if !is_dot_supported(build, &help) {
        let msg = format!(
            "Native DoT via `netsh dnsclient` requires Windows 11 24H2 (build {MIN_DOT_WINDOWS_BUILD}+) or Windows Server 2025 (current build {build}). Use DoH on this Windows build."
        );
        if dot.mode == DotMode::Strict {
            return Err(BackendError::InvalidInput {
                field: "dot_mode",
                detail: msg,
            });
        }
        tracing::warn!(adapter = %adapter, build, mode = %dot.mode, "{msg}");
        return Ok(());
    }

    let host = match dot.host.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => h,
        None => ":", // Windows default DoT port 853 marker for Auto mode without explicit host.
    };

    let global_args: Vec<String> = build_dot_global_args()
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    if let Err(err) = run_netsh(&global_args) {
        tracing::debug!(error = %err, "netsh global dot=yes returned non-zero (may already be set)");
    }

    for server in servers {
        let add_args = if host == ":" {
            vec![
                "dnsclient".to_owned(),
                "add".to_owned(),
                "encryption".to_owned(),
                format!("server={server}"),
                "dothost=:".to_owned(),
                "autoupgrade=yes".to_owned(),
                "udpfallback=yes".to_owned(),
            ]
        } else {
            build_dot_encryption_args("add", *server, host, dot.mode)?
        };
        if let Err(add_err) = run_netsh(&add_args) {
            tracing::debug!(server = %server, error = %add_err, "add encryption failed; trying set");
            let set_args = if host == ":" {
                vec![
                    "dnsclient".to_owned(),
                    "set".to_owned(),
                    "encryption".to_owned(),
                    format!("server={server}"),
                    "dothost=:".to_owned(),
                    "autoupgrade=yes".to_owned(),
                    "udpfallback=yes".to_owned(),
                ]
            } else {
                build_dot_encryption_args("set", *server, host, dot.mode)?
            };
            run_netsh(&set_args).map_err(|err| BackendError::InvalidInput {
                field: "dot_apply",
                detail: format!("failed to configure DoT for {server} on {adapter}: {err}"),
            })?;
        }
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

fn apply_nameservers_with_doh(
    guid: GUID,
    adapter: &AdapterId,
    base_flags: u64,
    nameservers: &str,
    server_count: usize,
    doh: &DohSettings,
    family_label: &'static str,
) -> Result<(), BackendError> {
    if doh.mode == DohMode::Off || server_count == 0 {
        return apply_raw_nameservers(guid, adapter, base_flags, nameservers, family_label);
    }

    let mut wide_ns = str_to_utf16_nul(nameservers, "NameServer")?;
    let mut wide_template = match &doh.template {
        Some(url) if !url.trim().is_empty() => Some(str_to_utf16_nul(url.trim(), "DohTemplate")?),
        _ => None,
    };
    let doh_flags = doh_flags_for_mode(doh.mode);

    let mut doh_entries: Vec<DNS_DOH_SERVER_SETTINGS> = (0..server_count)
        .map(|_| DNS_DOH_SERVER_SETTINGS {
            Template: wide_template
                .as_mut()
                .map(|buf| PWSTR(buf.as_mut_ptr()))
                .unwrap_or(PWSTR::null()),
            Flags: doh_flags,
        })
        .collect();
    let mut props: Vec<DNS_SERVER_PROPERTY> = doh_entries
        .iter_mut()
        .enumerate()
        .map(|(idx, entry)| DNS_SERVER_PROPERTY {
            Version: DNS_SERVER_PROPERTY_VERSION1,
            ServerIndex: idx as u32,
            Type: DnsServerDohProperty,
            Property: DNS_SERVER_PROPERTY_TYPES {
                DohSettings: entry as *mut DNS_DOH_SERVER_SETTINGS,
            },
        })
        .collect();

    let settings3 = DNS_INTERFACE_SETTINGS3 {
        Version: DNS_INTERFACE_SETTINGS_VERSION3,
        Flags: base_flags | u64::from(DNS_SETTING_DOH),
        NameServer: PWSTR(wide_ns.as_mut_ptr()),
        cServerProperties: props.len() as u32,
        ServerProperties: props.as_mut_ptr(),
        ..DNS_INTERFACE_SETTINGS3::default()
    };

    // SAFETY: `settings3`, `wide_ns`, `wide_template`, `doh_entries`, and `props`
    // all remain live and unmoved for the entire synchronous Win32 call.
    let status = unsafe {
        SetInterfaceDnsSettings(
            guid,
            (&settings3 as *const DNS_INTERFACE_SETTINGS3).cast::<DNS_INTERFACE_SETTINGS>(),
        )
    };
    if status == NO_ERROR {
        return Ok(());
    }

    if status.0 == WIN32_ERROR_NOT_SUPPORTED || status.0 == WIN32_ERROR_INVALID_PARAMETER {
        if doh.mode == DohMode::Strict {
            return Err(BackendError::from_win32(
                "SetInterfaceDnsSettings(DoH)",
                format!("{adapter} ({family_label})"),
                status.0,
                "Strict DoH is not supported on this Windows build; refusing to fall back to plaintext DNS",
            ));
        }
        tracing::warn!(
            adapter = %adapter,
            family = family_label,
            code = status.0,
            mode = %doh.mode,
            "Windows build rejected DNS_INTERFACE_SETTINGS3 DoH settings; falling back to plain DNS"
        );
        return apply_raw_nameservers(guid, adapter, base_flags, nameservers, family_label);
    }

    Err(BackendError::from_win32(
        "SetInterfaceDnsSettings(DoH)",
        format!("{adapter} ({family_label})"),
        status.0,
        "failed to apply per-interface DNS + DoH settings",
    ))
}

/// Converts a [`DohMode`] into Win32 `DNS_DOH_SERVER_SETTINGS_*` flags.
pub const fn doh_flags_for_mode(mode: DohMode) -> u64 {
    match mode {
        DohMode::Off => 0,
        DohMode::Auto => DNS_DOH_SERVER_SETTINGS_ENABLE_AUTO as u64,
        DohMode::AutoFallback => {
            (DNS_DOH_SERVER_SETTINGS_ENABLE | DNS_DOH_SERVER_SETTINGS_FALLBACK_TO_UDP) as u64
        }
        DohMode::Strict => DNS_DOH_SERVER_SETTINGS_ENABLE as u64,
    }
}

/// Maps Win32 `DNS_DOH_SERVER_SETTINGS_*` flags back into a [`DohMode`].
pub const fn doh_mode_from_flags(flags: u64) -> DohMode {
    let f = flags as u32;
    if (f & DNS_DOH_SERVER_SETTINGS_ENABLE) != 0 {
        if (f & DNS_DOH_SERVER_SETTINGS_FALLBACK_TO_UDP) != 0 {
            DohMode::AutoFallback
        } else {
            DohMode::Strict
        }
    } else if (f & DNS_DOH_SERVER_SETTINGS_ENABLE_AUTO) != 0 {
        DohMode::Auto
    } else {
        DohMode::Off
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

    #[test]
    fn doh_flags_roundtrip_all_modes() {
        for mode in [
            DohMode::Off,
            DohMode::Auto,
            DohMode::AutoFallback,
            DohMode::Strict,
        ] {
            let flags = doh_flags_for_mode(mode);
            assert_eq!(doh_mode_from_flags(flags), mode);
        }
    }

    #[test]
    fn dot_build_gate_and_netsh_args_validate_strictly() {
        assert!(!is_dot_supported(
            22_631,
            "Usage: add encryption [dohtemplate=]"
        ));
        assert!(!is_dot_supported(
            26_100,
            "Usage: add encryption [dohtemplate=]"
        ));
        assert!(is_dot_supported(
            26_100,
            "Usage: add encryption [server=] [dothost=] [autoupgrade=] [udpfallback=]"
        ));

        assert_eq!(
            build_dot_global_args(),
            ["dnsclient", "add", "global", "dot=yes"]
        );

        let args = build_dot_encryption_args(
            "add",
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            "one.one.one.one",
            DotMode::Strict,
        )
        .unwrap();
        assert_eq!(
            args,
            vec![
                "dnsclient",
                "add",
                "encryption",
                "server=1.1.1.1",
                "dothost=one.one.one.one:853",
                "autoupgrade=yes",
                "udpfallback=no",
            ]
        );
        assert!(
            build_dot_encryption_args(
                "add",
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                "one.one.one.one; calc",
                DotMode::Strict,
            )
            .is_err()
        );
        assert_eq!(
            build_dot_delete_args(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))),
            vec![
                "dnsclient",
                "delete",
                "encryption",
                "server=9.9.9.9",
                "protocol=dot",
            ]
        );
    }
}
