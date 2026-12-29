//! Win32 IP Helper adapter enumeration and event-driven link-change listener.
//!
//! All `unsafe` FFI calls for adapter inspection and MIB change notifications are
//! confined to small safe wrappers in this module with RAII cleanup guards.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fmt;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::slice;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};

use windows::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS, HANDLE, NO_ERROR, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, ConvertInterfaceLuidToAlias, ConvertInterfaceLuidToGuid, FreeMibTable,
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses, GetIpForwardTable2,
    IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DHCP_ENABLED, IP_ADAPTER_IPV4_ENABLED,
    IP_ADAPTER_IPV6_ENABLED, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
    MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, MibAddInstance, MibDeleteInstance,
    MibInitialNotification, MibParameterNotification, NotifyIpInterfaceChange,
    NotifyUnicastIpAddressChange,
};
use windows::Win32::NetworkManagement::Ndis::{
    IF_MAX_STRING_SIZE, IF_OPER_STATUS, IfOperStatusDormant, IfOperStatusDown,
    IfOperStatusLowerLayerDown, IfOperStatusNotPresent, IfOperStatusTesting, IfOperStatusUnknown,
    IfOperStatusUp, NET_LUID_LH,
};
use windows::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
    SOCKET_ADDRESS,
};
use windows::core::{GUID, PSTR, PWSTR};

use crate::traits::{
    AdapterDnsConfig, AdapterId, AdapterInfo, BackendError, DnsProfile, IcsState, IpFamily,
    LinkChangeKind, NetworkBackend, NetworkChangeEvent, OperationalStatus, classify_adapter_kind,
    format_guid, format_mac, normalize_guid,
};

/// Initial buffer size recommended by Microsoft docs for `GetAdaptersAddresses`.
const INITIAL_ADAPTERS_BUFFER_BYTES: usize = 15 * 1024;
/// Maximum retry count when `GetAdaptersAddresses` returns `ERROR_BUFFER_OVERFLOW`.
const MAX_ENUM_ATTEMPTS: usize = 4;
/// Upper bound on linked-list nodes walked in Win32 adapter tables.
const MAX_LINKED_LIST_NODES: usize = 4096;
/// Explicit bound for adapter description/friendly-name wide strings.
const MAX_ADAPTER_TEXT_UNITS: usize = 1024;
/// Explicit bound for narrow ANSI `AdapterName` GUID strings.
const MAX_ADAPTER_NAME_BYTES: usize = 256;
/// Default capacity for the non-blocking callback event channel.
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 256;

/// Live Windows backend implementing Phase 1 read-only adapter inspection.
///
/// Mutating operations return [`BackendError::NotImplemented`] until Phases 2 and 3
/// introduce `dns.rs` and `ics.rs`.
#[derive(Debug, Default)]
pub struct Win32AdapterBackend;

impl Win32AdapterBackend {
    /// Creates a new read-only Win32 IP Helper backend.
    pub const fn new() -> Self {
        Self
    }
}

impl NetworkBackend for Win32AdapterBackend {
    fn list_adapters(&self) -> Result<Vec<AdapterInfo>, BackendError> {
        enumerate_adapters()
    }

    fn get_ics_state(&self) -> Result<IcsState, BackendError> {
        Err(BackendError::NotImplemented {
            feature: "ICS state inspection (COM INetSharingManager)",
            phase: 3,
        })
    }

    fn get_adapter_dns_config(
        &self,
        _adapter: &AdapterId,
    ) -> Result<AdapterDnsConfig, BackendError> {
        Err(BackendError::NotImplemented {
            feature: "DNS settings inspection (GetInterfaceDnsSettings)",
            phase: 2,
        })
    }

    fn apply_adapter_dns_config(
        &self,
        _adapter: &AdapterId,
        _config: &AdapterDnsConfig,
    ) -> Result<(), BackendError> {
        Err(BackendError::NotImplemented {
            feature: "explicit DNS configuration update (SetInterfaceDnsSettings)",
            phase: 2,
        })
    }

    fn apply_dns(&self, _adapter: &AdapterId, _profile: &DnsProfile) -> Result<(), BackendError> {
        Err(BackendError::NotImplemented {
            feature: "DNS profile switching (SetInterfaceDnsSettings)",
            phase: 2,
        })
    }

    fn flush_dns(&self) -> Result<(), BackendError> {
        Err(BackendError::NotImplemented {
            feature: "DNS cache flush (DnsFlushResolverCache)",
            phase: 2,
        })
    }

    fn enable_ics(
        &self,
        _public_adapter: &AdapterId,
        _private_adapter: &AdapterId,
    ) -> Result<(), BackendError> {
        Err(BackendError::NotImplemented {
            feature: "ICS enablement (COM INetSharingManager)",
            phase: 3,
        })
    }

    fn disable_ics(&self) -> Result<(), BackendError> {
        Err(BackendError::NotImplemented {
            feature: "ICS disablement (COM INetSharingManager)",
            phase: 3,
        })
    }

    fn reset_adapter(
        &self,
        _adapter: &AdapterId,
        _restart_wait_ms: u64,
        _revert_timeout_secs: Option<u64>,
    ) -> Result<(), BackendError> {
        Err(BackendError::NotImplemented {
            feature: "individual adapter restart",
            phase: 4,
        })
    }
}

/// RAII owner for tables allocated by IP Helper functions freed via `FreeMibTable`.
struct MibTableGuard<T> {
    ptr: *mut T,
}

impl<T> MibTableGuard<T> {
    fn new(ptr: *mut T) -> Self {
        Self { ptr }
    }

    fn as_ptr(&self) -> *const T {
        self.ptr.cast_const()
    }
}

impl<T> Drop for MibTableGuard<T> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was allocated by an IP Helper `*Table2` API and is
            // freed exactly once here via `FreeMibTable`.
            unsafe {
                FreeMibTable(self.ptr.cast::<c_void>());
            }
            self.ptr = ptr::null_mut();
        }
    }
}

#[derive(Debug)]
struct DefaultRouteInfo {
    route_luids: HashSet<u64>,
    gateways_by_luid: HashMap<u64, Vec<IpAddr>>,
}

/// Enumerates physical and virtual Windows network adapters using `GetAdaptersAddresses`
/// and correlates default routes via `GetIpForwardTable2`.
pub fn enumerate_adapters() -> Result<Vec<AdapterInfo>, BackendError> {
    let default_routes = query_default_routes()?;
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX;

    let mut buffer_bytes = INITIAL_ADAPTERS_BUFFER_BYTES;
    let mut aligned_buf: Vec<u64> = Vec::new();

    for attempt in 0..MAX_ENUM_ATTEMPTS {
        let word_len = buffer_bytes.div_ceil(size_of::<u64>()).max(1);
        aligned_buf.clear();
        aligned_buf.resize(word_len, 0);
        let mut size_param =
            u32::try_from(word_len.saturating_mul(size_of::<u64>())).map_err(|_| {
                BackendError::InvalidInput {
                    field: "buffer_size",
                    detail: "GetAdaptersAddresses buffer exceeded u32::MAX".to_owned(),
                }
            })?;

        // SAFETY: `aligned_buf` is 8-byte aligned (matching `IP_ADAPTER_ADDRESSES_LH`),
        // writable for `size_param` bytes, and lives for the duration of the call.
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC.0),
                flags,
                None,
                Some(aligned_buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut size_param,
            )
        };

        if status == ERROR_NO_DATA.0 {
            return Ok(Vec::new());
        }
        if status == ERROR_BUFFER_OVERFLOW.0 {
            buffer_bytes = (size_param as usize).max(buffer_bytes.saturating_mul(2));
            tracing::debug!(
                attempt = attempt + 1,
                required_bytes = buffer_bytes,
                "GetAdaptersAddresses buffer grew; retrying"
            );
            continue;
        }
        if status != ERROR_SUCCESS.0 {
            return Err(BackendError::from_win32(
                "GetAdaptersAddresses",
                "all adapters",
                status,
                "failed to enumerate network adapters",
            ));
        }

        // SAFETY: `GetAdaptersAddresses` succeeded and populated a valid linked list
        // of `IP_ADAPTER_ADDRESSES_LH` entries inside `aligned_buf`.
        let mut adapters = unsafe {
            parse_adapter_list(
                aligned_buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &default_routes,
            )
        }?;
        adapters.sort_by(|a, b| {
            Reverse(a.has_default_route)
                .cmp(&Reverse(b.has_default_route))
                .then_with(|| Reverse(a.status.is_up()).cmp(&Reverse(b.status.is_up())))
                .then_with(|| a.friendly_name.cmp(&b.friendly_name))
                .then_with(|| a.id.guid.cmp(&b.id.guid))
        });
        return Ok(adapters);
    }

    Err(BackendError::Win32 {
        operation: "GetAdaptersAddresses",
        target: "all adapters".to_owned(),
        code: ERROR_BUFFER_OVERFLOW.0,
        message: format!("buffer still too small after {MAX_ENUM_ATTEMPTS} attempts"),
    })
}

/// SAFETY: `head` must be null or point to a live `GetAdaptersAddresses` linked list
/// that remains immutable for the duration of this call.
unsafe fn parse_adapter_list(
    head: *const IP_ADAPTER_ADDRESSES_LH,
    default_routes: &DefaultRouteInfo,
) -> Result<Vec<AdapterInfo>, BackendError> {
    let mut adapters = Vec::new();
    let mut visited = HashSet::new();
    let mut current = head;

    while !current.is_null() {
        if visited.len() >= MAX_LINKED_LIST_NODES {
            return Err(BackendError::Win32 {
                operation: "GetAdaptersAddresses",
                target: "linked list".to_owned(),
                code: 0,
                message: "exceeded maximum adapter list length".to_owned(),
            });
        }
        if !visited.insert(current as usize) {
            return Err(BackendError::Win32 {
                operation: "GetAdaptersAddresses",
                target: "linked list".to_owned(),
                code: 0,
                message: "detected cycle in adapter linked list".to_owned(),
            });
        }

        // SAFETY: `current` is non-null, properly aligned, and points to a valid
        // `IP_ADAPTER_ADDRESSES_LH` inside the `GetAdaptersAddresses` buffer.
        let entry = unsafe { &*current };
        adapters.push(unsafe { parse_single_adapter(entry, default_routes) }?);
        current = entry.Next.cast_const();
    }

    Ok(adapters)
}

/// SAFETY: `entry` and all non-null pointers reachable from it must remain valid for
/// the duration of this call (guaranteed while `aligned_buf` is alive and unmodified).
unsafe fn parse_single_adapter(
    entry: &IP_ADAPTER_ADDRESSES_LH,
    default_routes: &DefaultRouteInfo,
) -> Result<AdapterInfo, BackendError> {
    // SAFETY: Union fields are initialized by Windows in `IP_ADAPTER_ADDRESSES_LH`.
    let if_index = unsafe { entry.Anonymous1.Anonymous.IfIndex };
    let flags = unsafe { entry.Anonymous2.Flags };
    let luid = unsafe { entry.Luid.Value };

    let adapter_name = unsafe { pstr_to_string(entry.AdapterName, MAX_ADAPTER_NAME_BYTES) }?;
    let guid = match guid_from_luid(luid) {
        Ok(converted) => converted,
        Err(err) => {
            tracing::debug!(
                luid = format_args!("{luid:#018x}"),
                error = %err,
                "ConvertInterfaceLuidToGuid failed; falling back to AdapterName"
            );
            normalize_guid(&adapter_name)?
        }
    };

    // SAFETY: `entry` comes from the live `GetAdaptersAddresses` buffer for this loop iteration;
    // `pwstr_to_string` bounds reads to `MAX_ADAPTER_TEXT_UNITS` and stops at NUL.
    let friendly_name =
        unsafe { pwstr_to_string(entry.FriendlyName, MAX_ADAPTER_TEXT_UNITS, "FriendlyName") }?;
    // SAFETY: Same live `entry` buffer; read is bounded by `MAX_ADAPTER_TEXT_UNITS` until NUL.
    let description =
        unsafe { pwstr_to_string(entry.Description, MAX_ADAPTER_TEXT_UNITS, "Description") }?;
    let interface_alias = match alias_from_luid(luid) {
        Ok(alias) if !alias.is_empty() => alias,
        Ok(_) => friendly_name.clone(),
        Err(err) => {
            tracing::debug!(
                luid = format_args!("{luid:#018x}"),
                error = %err,
                "ConvertInterfaceLuidToAlias failed; falling back to FriendlyName"
            );
            friendly_name.clone()
        }
    };

    let mac_len = (entry.PhysicalAddressLength as usize).min(entry.PhysicalAddress.len());
    let mac_address = entry.PhysicalAddress.get(..mac_len).and_then(format_mac);

    // SAFETY: `entry.FirstUnicastAddress` is valid while the `GetAdaptersAddresses` buffer is live;
    // `collect_unicast_ips` walks the linked list with a bounded cap and checks null pointers.
    let (ipv4_addresses, ipv6_addresses) =
        unsafe { collect_unicast_ips(entry.FirstUnicastAddress) };
    // SAFETY: `entry.FirstGatewayAddress` is valid while the `GetAdaptersAddresses` buffer is live.
    let mut default_gateways = unsafe { collect_gateway_ips(entry.FirstGatewayAddress) };
    if let Some(route_gateways) = default_routes.gateways_by_luid.get(&luid) {
        for gw in route_gateways {
            push_unique(&mut default_gateways, *gw);
        }
    }
    let has_default_route =
        default_routes.route_luids.contains(&luid) || !default_gateways.is_empty();
    // SAFETY: `entry.FirstDnsServerAddress` is valid while the `GetAdaptersAddresses` buffer is live.
    let dns_servers = unsafe { collect_dns_ips(entry.FirstDnsServerAddress) };

    let kind = classify_adapter_kind(entry.IfType, &description, &friendly_name);
    let status = map_oper_status(entry.OperStatus);

    Ok(AdapterInfo {
        id: AdapterId {
            luid,
            guid,
            if_index,
            ipv6_if_index: entry.Ipv6IfIndex,
        },
        friendly_name,
        interface_alias,
        description,
        kind,
        status,
        mac_address,
        mtu: entry.Mtu,
        transmit_link_speed_bps: normalize_link_speed(entry.TransmitLinkSpeed),
        receive_link_speed_bps: normalize_link_speed(entry.ReceiveLinkSpeed),
        ipv4_addresses,
        ipv6_addresses,
        default_gateways,
        has_default_route,
        dns_servers,
        dhcp_v4_enabled: (flags & IP_ADAPTER_DHCP_ENABLED) != 0,
        ipv4_enabled: (flags & IP_ADAPTER_IPV4_ENABLED) != 0,
        ipv6_enabled: (flags & IP_ADAPTER_IPV6_ENABLED) != 0,
    })
}

fn query_default_routes() -> Result<DefaultRouteInfo, BackendError> {
    let mut raw_table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    // SAFETY: `raw_table` is a valid out-pointer populated by `GetIpForwardTable2`.
    let status = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut raw_table) };
    if status != NO_ERROR {
        return Err(BackendError::from_win32(
            "GetIpForwardTable2",
            "routing table",
            status.0,
            "failed to query default routes",
        ));
    }

    let mut info = DefaultRouteInfo {
        route_luids: HashSet::new(),
        gateways_by_luid: HashMap::new(),
    };
    if raw_table.is_null() {
        return Ok(info);
    }

    // Wrap immediately in RAII guard so `FreeMibTable` always runs.
    let guard = MibTableGuard::new(raw_table);
    let table_ptr = guard.as_ptr();
    // SAFETY: `table_ptr` is non-null and initialized by `GetIpForwardTable2`.
    let num_entries = unsafe { (*table_ptr).NumEntries } as usize;
    if num_entries == 0 {
        return Ok(info);
    }

    // SAFETY: `MIB_IPFORWARD_TABLE2` uses a flexible trailing array of `NumEntries` rows.
    let rows = unsafe {
        let first_row = ptr::addr_of!((*table_ptr).Table).cast::<MIB_IPFORWARD_ROW2>();
        slice::from_raw_parts(first_row, num_entries)
    };

    for row in rows {
        if row.DestinationPrefix.PrefixLength != 0 {
            continue;
        }
        // SAFETY: `InterfaceLuid` is initialized by `GetIpForwardTable2`.
        let luid = unsafe { row.InterfaceLuid.Value };
        info.route_luids.insert(luid);
        if let Some(next_hop) = sockaddr_inet_to_ip(&row.NextHop)
            && !next_hop.is_unspecified()
        {
            let entry = info.gateways_by_luid.entry(luid).or_default();
            push_unique(entry, next_hop);
        }
    }

    Ok(info)
}

fn guid_from_luid(luid: u64) -> Result<String, BackendError> {
    let raw_luid = NET_LUID_LH { Value: luid };
    let mut guid = GUID::default();
    // SAFETY: Both pointers reference valid stack variables for the duration of the call.
    let status = unsafe { ConvertInterfaceLuidToGuid(&raw_luid, &mut guid) };
    if status != NO_ERROR {
        return Err(BackendError::from_win32(
            "ConvertInterfaceLuidToGuid",
            format!("{luid:#018x}"),
            status.0,
            "failed to convert NET_LUID to GUID",
        ));
    }
    Ok(format_guid(guid.data1, guid.data2, guid.data3, guid.data4))
}

fn alias_from_luid(luid: u64) -> Result<String, BackendError> {
    let raw_luid = NET_LUID_LH { Value: luid };
    let mut buf = [0u16; IF_MAX_STRING_SIZE as usize + 1];
    // SAFETY: `raw_luid` is valid and `buf` is sized to `IF_MAX_STRING_SIZE + 1`.
    let status = unsafe { ConvertInterfaceLuidToAlias(&raw_luid, &mut buf) };
    if status != NO_ERROR {
        return Err(BackendError::from_win32(
            "ConvertInterfaceLuidToAlias",
            format!("{luid:#018x}"),
            status.0,
            "failed to convert NET_LUID to interface alias",
        ));
    }
    u16_buf_to_string(&buf, "InterfaceAlias")
}

/// SAFETY: `head` must be null or a valid `IP_ADAPTER_UNICAST_ADDRESS_LH` list.
unsafe fn collect_unicast_ips(
    head: *mut windows::Win32::NetworkManagement::IpHelper::IP_ADAPTER_UNICAST_ADDRESS_LH,
) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    let mut current = head.cast_const();
    let mut steps = 0usize;

    while !current.is_null() && steps < MAX_LINKED_LIST_NODES {
        // SAFETY: `current` is a live node in the adapter buffer.
        let node = unsafe { &*current };
        if let Some(ip) = unsafe { socket_address_to_ip(&node.Address) } {
            match ip {
                IpAddr::V4(addr) => push_unique(&mut ipv4, addr),
                IpAddr::V6(addr) => push_unique(&mut ipv6, addr),
            }
        }
        current = node.Next.cast_const();
        steps = steps.saturating_add(1);
    }

    (ipv4, ipv6)
}

/// SAFETY: `head` must be null or a valid `IP_ADAPTER_GATEWAY_ADDRESS_LH` list.
unsafe fn collect_gateway_ips(
    head: *mut windows::Win32::NetworkManagement::IpHelper::IP_ADAPTER_GATEWAY_ADDRESS_LH,
) -> Vec<IpAddr> {
    let mut gateways = Vec::new();
    let mut current = head.cast_const();
    let mut steps = 0usize;

    while !current.is_null() && steps < MAX_LINKED_LIST_NODES {
        // SAFETY: `current` is a live node in the adapter buffer.
        let node = unsafe { &*current };
        if let Some(ip) = unsafe { socket_address_to_ip(&node.Address) }
            && !ip.is_unspecified()
        {
            push_unique(&mut gateways, ip);
        }
        current = node.Next.cast_const();
        steps = steps.saturating_add(1);
    }

    gateways
}

/// SAFETY: `head` must be null or a valid `IP_ADAPTER_DNS_SERVER_ADDRESS_XP` list.
unsafe fn collect_dns_ips(
    head: *mut windows::Win32::NetworkManagement::IpHelper::IP_ADAPTER_DNS_SERVER_ADDRESS_XP,
) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    let mut current = head.cast_const();
    let mut steps = 0usize;

    while !current.is_null() && steps < MAX_LINKED_LIST_NODES {
        // SAFETY: `current` is a live node in the adapter buffer.
        let node = unsafe { &*current };
        if let Some(ip) = unsafe { socket_address_to_ip(&node.Address) } {
            push_unique(&mut servers, ip);
        }
        current = node.Next.cast_const();
        steps = steps.saturating_add(1);
    }

    servers
}

/// SAFETY: If `addr.lpSockaddr` is non-null, it must point to at least
/// `addr.iSockaddrLength` readable bytes.
unsafe fn socket_address_to_ip(addr: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let ptr = addr.lpSockaddr.cast::<u8>();
    let len = usize::try_from(addr.iSockaddrLength).ok()?;
    if ptr.is_null() || len < size_of::<ADDRESS_FAMILY>() {
        return None;
    }

    // SAFETY: Checked `len >= size_of::<ADDRESS_FAMILY>()`; `read_unaligned` handles
    // arbitrary alignment of OS-supplied `SOCKADDR` buffers.
    let family = unsafe { ptr.cast::<ADDRESS_FAMILY>().read_unaligned() };
    if family == AF_INET {
        if len < size_of::<SOCKADDR_IN>() {
            return None;
        }
        // SAFETY: Length verified for `SOCKADDR_IN`.
        let sa = unsafe { ptr.cast::<SOCKADDR_IN>().read_unaligned() };
        let octets = unsafe { sa.sin_addr.S_un.S_un_b };
        Some(IpAddr::V4(Ipv4Addr::new(
            octets.s_b1,
            octets.s_b2,
            octets.s_b3,
            octets.s_b4,
        )))
    } else if family == AF_INET6 {
        if len < size_of::<SOCKADDR_IN6>() {
            return None;
        }
        // SAFETY: Length verified for `SOCKADDR_IN6`.
        let sa6 = unsafe { ptr.cast::<SOCKADDR_IN6>().read_unaligned() };
        let bytes = unsafe { sa6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

fn sockaddr_inet_to_ip(addr: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: Reading the discriminator `si_family` is always valid for `SOCKADDR_INET`.
    let family = unsafe { addr.si_family };
    if family == AF_INET {
        // SAFETY: `si_family == AF_INET` guarantees `Ipv4` is the active union member.
        let octets = unsafe { addr.Ipv4.sin_addr.S_un.S_un_b };
        Some(IpAddr::V4(Ipv4Addr::new(
            octets.s_b1,
            octets.s_b2,
            octets.s_b3,
            octets.s_b4,
        )))
    } else if family == AF_INET6 {
        // SAFETY: `si_family == AF_INET6` guarantees `Ipv6` is the active union member.
        let bytes = unsafe { addr.Ipv6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

/// Converts a bounded, NUL-terminated UTF-16 slice into a `String`.
pub fn u16_buf_to_string(buf: &[u16], field: &'static str) -> Result<String, BackendError> {
    let nul_pos =
        buf.iter()
            .position(|unit| *unit == 0)
            .ok_or_else(|| BackendError::Utf16Conversion {
                field,
                detail: format!("buffer of length {} lacks a NUL terminator", buf.len()),
            })?;
    let slice = buf
        .get(..nul_pos)
        .ok_or_else(|| BackendError::Utf16Conversion {
            field,
            detail: "invalid NUL terminator offset".to_owned(),
        })?;
    String::from_utf16(slice).map_err(|err| BackendError::Utf16Conversion {
        field,
        detail: err.to_string(),
    })
}

/// Encodes a Rust string into a NUL-terminated UTF-16 buffer, rejecting embedded NULs.
pub fn str_to_utf16_nul(input: &str, field: &'static str) -> Result<Vec<u16>, BackendError> {
    if input.contains('\0') {
        return Err(BackendError::Utf16Conversion {
            field,
            detail: "embedded NUL character is not permitted".to_owned(),
        });
    }
    let mut wide: Vec<u16> = input.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// SAFETY: If `ptr` is non-null, it must be readable up to the first NUL terminator
/// or `max_units` `u16` elements, whichever comes first.
pub(crate) unsafe fn pwstr_to_string(
    ptr: PWSTR,
    max_units: usize,
    field: &'static str,
) -> Result<String, BackendError> {
    if ptr.0.is_null() {
        return Ok(String::new());
    }
    let mut units = Vec::new();
    for offset in 0..max_units {
        // SAFETY: Caller guarantees readable memory up to NUL or `max_units`.
        let unit = unsafe { ptr.0.add(offset).read_unaligned() };
        if unit == 0 {
            return String::from_utf16(&units).map_err(|err| BackendError::Utf16Conversion {
                field,
                detail: err.to_string(),
            });
        }
        units.push(unit);
    }
    Err(BackendError::Utf16Conversion {
        field,
        detail: format!("string exceeded bound of {max_units} UTF-16 code units"),
    })
}

/// SAFETY: If `ptr` is non-null, it must be readable up to the first NUL byte
/// or `max_bytes` bytes, whichever comes first.
unsafe fn pstr_to_string(ptr: PSTR, max_bytes: usize) -> Result<String, BackendError> {
    if ptr.0.is_null() {
        return Ok(String::new());
    }
    let mut bytes = Vec::new();
    for offset in 0..max_bytes {
        // SAFETY: Caller guarantees readable memory up to NUL or `max_bytes`.
        let byte = unsafe { ptr.0.add(offset).read() };
        if byte == 0 {
            return String::from_utf8(bytes).map_err(|err| BackendError::Utf16Conversion {
                field: "AdapterName",
                detail: err.to_string(),
            });
        }
        bytes.push(byte);
    }
    Err(BackendError::Utf16Conversion {
        field: "AdapterName",
        detail: format!("string exceeded bound of {max_bytes} bytes"),
    })
}

const fn normalize_link_speed(raw: u64) -> Option<u64> {
    if raw == 0 || raw == u64::MAX {
        None
    } else {
        Some(raw)
    }
}

fn push_unique<T: PartialEq>(target: &mut Vec<T>, value: T) {
    if !target.contains(&value) {
        target.push(value);
    }
}

fn map_oper_status(status: IF_OPER_STATUS) -> OperationalStatus {
    if status == IfOperStatusUp {
        OperationalStatus::Up
    } else if status == IfOperStatusDown {
        OperationalStatus::Down
    } else if status == IfOperStatusTesting {
        OperationalStatus::Testing
    } else if status == IfOperStatusUnknown {
        OperationalStatus::Unknown
    } else if status == IfOperStatusDormant {
        OperationalStatus::Dormant
    } else if status == IfOperStatusNotPresent {
        OperationalStatus::NotPresent
    } else if status == IfOperStatusLowerLayerDown {
        OperationalStatus::LowerLayerDown
    } else {
        OperationalStatus::Unknown
    }
}

fn map_notification_type(kind: MIB_NOTIFICATION_TYPE) -> LinkChangeKind {
    if kind == MibParameterNotification {
        LinkChangeKind::Modified
    } else if kind == MibAddInstance {
        LinkChangeKind::Added
    } else if kind == MibDeleteInstance {
        LinkChangeKind::Deleted
    } else if kind == MibInitialNotification {
        LinkChangeKind::Initial
    } else {
        LinkChangeKind::Modified
    }
}

fn map_address_family(family: ADDRESS_FAMILY) -> IpFamily {
    if family == AF_INET {
        IpFamily::Ipv4
    } else if family == AF_INET6 {
        IpFamily::Ipv6
    } else {
        IpFamily::Unknown(family.0)
    }
}

struct CallbackState {
    tx: SyncSender<NetworkChangeEvent>,
}

/// RAII owner for a single `Notify*Change` handle and its paired `Arc<CallbackState>`.
struct NotificationHandleGuard {
    handle: HANDLE,
    context: *const CallbackState,
    kind: &'static str,
}

// SAFETY: `HANDLE` returned by `Notify*Change` is safe to cancel from any non-callback
// thread via `CancelMibChangeNotify2`, and `CallbackState` only holds a `SyncSender`,
// which is `Send + Sync`.
unsafe impl Send for NotificationHandleGuard {}

impl Drop for NotificationHandleGuard {
    fn drop(&mut self) {
        if !self.handle.0.is_null() {
            // SAFETY: `CancelMibChangeNotify2` synchronously waits for any in-flight
            // callback to exit before returning, so dropping the `Arc<CallbackState>`
            // immediately afterward cannot create a dangling pointer.
            // Callers must never drop `LinkChangeMonitor` from inside the OS callback.
            let status: WIN32_ERROR = unsafe { CancelMibChangeNotify2(self.handle) };
            if status != NO_ERROR {
                tracing::warn!(
                    kind = self.kind,
                    code = status.0,
                    "CancelMibChangeNotify2 returned non-zero status"
                );
            }
            self.handle = HANDLE::default();
        }
        if !self.context.is_null() {
            // SAFETY: Matches the `Arc::into_raw` performed when registering this handle,
            // and executes strictly after `CancelMibChangeNotify2` has returned.
            let _ = unsafe { Arc::from_raw(self.context) };
            self.context = ptr::null();
        }
    }
}

/// Event-driven listener wrapping `NotifyIpInterfaceChange` and
/// `NotifyUnicastIpAddressChange` with automatic unregistration on drop.
pub struct LinkChangeMonitor {
    _interface_guard: NotificationHandleGuard,
    _address_guard: NotificationHandleGuard,
}

impl fmt::Debug for LinkChangeMonitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkChangeMonitor").finish_non_exhaustive()
    }
}

impl LinkChangeMonitor {
    /// Registers OS link and unicast IP change notifications on `AF_UNSPEC` and returns
    /// both the RAII monitor handle and the receiving end of the bounded event channel.
    pub fn start(
        channel_capacity: usize,
        initial_notification: bool,
    ) -> Result<(Self, Receiver<NetworkChangeEvent>), BackendError> {
        let capacity = channel_capacity.max(1);
        let (tx, rx) = mpsc::sync_channel(capacity);
        let state = Arc::new(CallbackState { tx });
        let initial_flag: u8 = u8::from(initial_notification);

        let interface_guard = register_interface_change(&state, initial_flag)?;
        // If registering unicast notifications fails, `interface_guard` drops cleanly.
        let address_guard = register_unicast_change(&state, initial_flag)?;

        Ok((
            Self {
                _interface_guard: interface_guard,
                _address_guard: address_guard,
            },
            rx,
        ))
    }
}

fn register_interface_change(
    state: &Arc<CallbackState>,
    initial_flag: u8,
) -> Result<NotificationHandleGuard, BackendError> {
    let raw_ctx = Arc::into_raw(Arc::clone(state));
    let mut handle = HANDLE::default();
    // SAFETY: `ip_interface_callback` is `extern "system"`, `raw_ctx` stays alive
    // until `CancelMibChangeNotify2` returns in `NotificationHandleGuard::drop`
    // (or is reclaimed below on registration failure).
    let status = unsafe {
        NotifyIpInterfaceChange(
            AF_UNSPEC,
            Some(ip_interface_callback),
            Some(raw_ctx.cast::<c_void>()),
            initial_flag,
            &mut handle,
        )
    };
    if status != NO_ERROR {
        // SAFETY: Registration failed, so the OS never retains `raw_ctx`.
        let _ = unsafe { Arc::from_raw(raw_ctx) };
        return Err(BackendError::from_win32(
            "NotifyIpInterfaceChange",
            "AF_UNSPEC",
            status.0,
            "failed to register interface change callback",
        ));
    }
    Ok(NotificationHandleGuard {
        handle,
        context: raw_ctx,
        kind: "ip_interface",
    })
}

fn register_unicast_change(
    state: &Arc<CallbackState>,
    initial_flag: u8,
) -> Result<NotificationHandleGuard, BackendError> {
    let raw_ctx = Arc::into_raw(Arc::clone(state));
    let mut handle = HANDLE::default();
    // SAFETY: `unicast_address_callback` is `extern "system"`, `raw_ctx` stays alive
    // until `CancelMibChangeNotify2` returns in `NotificationHandleGuard::drop`
    // (or is reclaimed below on registration failure).
    let status = unsafe {
        NotifyUnicastIpAddressChange(
            AF_UNSPEC,
            Some(unicast_address_callback),
            Some(raw_ctx.cast::<c_void>()),
            initial_flag,
            &mut handle,
        )
    };
    if status != NO_ERROR {
        // SAFETY: Registration failed, so the OS never retains `raw_ctx`.
        let _ = unsafe { Arc::from_raw(raw_ctx) };
        return Err(BackendError::from_win32(
            "NotifyUnicastIpAddressChange",
            "AF_UNSPEC",
            status.0,
            "failed to register unicast IP address change callback",
        ));
    }
    Ok(NotificationHandleGuard {
        handle,
        context: raw_ctx,
        kind: "unicast_address",
    })
}

/// Non-blocking OS callback for `NotifyIpInterfaceChange`.
///
/// SAFETY: `callercontext` is guaranteed to originate from `Arc::into_raw` and remain
/// valid until `CancelMibChangeNotify2` completes. `row` is checked for null.
unsafe extern "system" fn ip_interface_callback(
    callercontext: *const c_void,
    row: *const MIB_IPINTERFACE_ROW,
    notificationtype: MIB_NOTIFICATION_TYPE,
) {
    if callercontext.is_null() || row.is_null() {
        return;
    }
    // SAFETY: Checked non-null; `row` is valid for the duration of the callback.
    let row_ref = unsafe { &*row };
    let luid = unsafe { row_ref.InterfaceLuid.Value };
    let event = NetworkChangeEvent::InterfaceChange {
        luid,
        if_index: row_ref.InterfaceIndex,
        family: map_address_family(row_ref.Family),
        connected: row_ref.Connected != 0,
        kind: map_notification_type(notificationtype),
    };
    // SAFETY: Checked non-null; points to live `CallbackState` owned by the guard.
    let state = unsafe { &*callercontext.cast::<CallbackState>() };
    enqueue_nonblocking(&state.tx, event);
}

/// Non-blocking OS callback for `NotifyUnicastIpAddressChange`.
///
/// SAFETY: `callercontext` is guaranteed to originate from `Arc::into_raw` and remain
/// valid until `CancelMibChangeNotify2` completes. `row` is checked for null.
unsafe extern "system" fn unicast_address_callback(
    callercontext: *const c_void,
    row: *const MIB_UNICASTIPADDRESS_ROW,
    notificationtype: MIB_NOTIFICATION_TYPE,
) {
    if callercontext.is_null() || row.is_null() {
        return;
    }
    // SAFETY: Checked non-null; `row` is valid for the duration of the callback.
    let row_ref = unsafe { &*row };
    let Some(address) = sockaddr_inet_to_ip(&row_ref.Address) else {
        return;
    };
    let luid = unsafe { row_ref.InterfaceLuid.Value };
    let event = NetworkChangeEvent::UnicastAddressChange {
        luid,
        if_index: row_ref.InterfaceIndex,
        address,
        kind: map_notification_type(notificationtype),
    };
    // SAFETY: Checked non-null; points to live `CallbackState` owned by the guard.
    let state = unsafe { &*callercontext.cast::<CallbackState>() };
    enqueue_nonblocking(&state.tx, event);
}

fn enqueue_nonblocking(tx: &SyncSender<NetworkChangeEvent>, event: NetworkChangeEvent) {
    match tx.try_send(event) {
        Ok(()) | Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
            // Never block or log heavily inside OS notification threads.
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn u16_buf_to_string_handles_valid_and_invalid_buffers() {
        let valid = [b'E' as u16, b't' as u16, b'h' as u16, 0, b'X' as u16];
        assert_eq!(u16_buf_to_string(&valid, "alias").unwrap(), "Eth");

        let unterminated = [b'A' as u16, b'B' as u16];
        assert!(matches!(
            u16_buf_to_string(&unterminated, "alias"),
            Err(BackendError::Utf16Conversion { .. })
        ));

        let bad_surrogate = [0xD800u16, 0u16];
        assert!(matches!(
            u16_buf_to_string(&bad_surrogate, "alias"),
            Err(BackendError::Utf16Conversion { .. })
        ));
    }

    #[test]
    fn str_to_utf16_nul_rejects_embedded_nul() {
        assert_eq!(str_to_utf16_nul("ok", "name").unwrap(), vec![111, 107, 0]);
        assert!(matches!(
            str_to_utf16_nul("bad\0name", "name"),
            Err(BackendError::Utf16Conversion { .. })
        ));
    }

    #[test]
    fn socket_address_to_ip_rejects_short_buffers() {
        let mut short = [0u8; 4];
        let sa = SOCKET_ADDRESS {
            lpSockaddr: short.as_mut_ptr().cast(),
            iSockaddrLength: 4,
        };
        // SAFETY: `short` is valid for 4 bytes and `socket_address_to_ip` checks `iSockaddrLength` before reading.
        assert_eq!(unsafe { socket_address_to_ip(&sa) }, None);

        let null_sa = SOCKET_ADDRESS {
            lpSockaddr: ptr::null_mut(),
            iSockaddrLength: 16,
        };
        // SAFETY: `socket_address_to_ip` returns `None` immediately when `lpSockaddr` is null.
        assert_eq!(unsafe { socket_address_to_ip(&null_sa) }, None);
    }

    #[test]
    fn normalize_link_speed_maps_unknown_sentinels() {
        assert_eq!(normalize_link_speed(0), None);
        assert_eq!(normalize_link_speed(u64::MAX), None);
        assert_eq!(normalize_link_speed(1_000_000_000), Some(1_000_000_000));
    }
}
