//! COM `INetSharingManager` controller for Windows Internet Connection Sharing (ICS).
//!
//! All COM initialization and interface pointers are strictly isolated on a dedicated
//! worker thread initialized with `COINIT_MULTITHREADED` and paired with `CoUninitialize`
//! in a `Drop` guard. Communication occurs solely over bounded `std::sync::mpsc` channels.

use std::fmt;
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, S_FALSE, S_OK};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    ICSSHARINGTYPE_PRIVATE, ICSSHARINGTYPE_PUBLIC, IEnumNetSharingEveryConnection, INetConnection,
    INetSharingConfiguration, INetSharingManager, NetSharingManager, SHARINGCONNECTIONTYPE,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::Variant::{VARIANT, VT_DISPATCH, VT_UNKNOWN, VariantClear};
use windows::core::{IUnknown, Interface};

use crate::dns::Win32DnsBackend;
use crate::traits::{
    AdapterDnsConfig, AdapterId, AdapterInfo, BackendError, DnsProfile, IcsEntry, IcsRole,
    IcsState, NetworkBackend, normalize_guid,
};

/// Bounded capacity for requests sent to the dedicated COM worker thread.
const ICS_CHANNEL_CAPACITY: usize = 16;
/// Safety upper bound on connections returned by `EnumEveryConnection`.
const MAX_ICS_CONNECTIONS: usize = 1024;

// Well-known HRESULT values surfaced by ICS / SharedAccess / RPC.
const HR_ERROR_SERVICE_DISABLED: i32 = 0x8007_0422_u32 as i32;
const HR_ERROR_SERVICE_NOT_ACTIVE: i32 = 0x8007_0426_u32 as i32;
const HR_ERROR_SERVICE_REQUEST_TIMEOUT: i32 = 0x8007_041D_u32 as i32;
const HR_REGDB_E_CLASSNOTREG: i32 = 0x8004_0154_u32 as i32;
const HR_RPC_S_SERVER_UNAVAILABLE: i32 = 0x8007_06BA_u32 as i32;
const HR_RPC_E_DISCONNECTED: i32 = 0x8001_0108_u32 as i32;
const HR_ERROR_NOT_SUPPORTED: i32 = 0x8007_0032_u32 as i32;

/// Combined live Windows backend covering Phases 1–3: adapter inspection, DNS control,
/// and COM-based Internet Connection Sharing (ICS).
pub struct Win32NetworkBackend {
    dns: Win32DnsBackend,
    ics: Mutex<Option<IcsClient>>,
}

impl fmt::Debug for Win32NetworkBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Win32NetworkBackend")
            .finish_non_exhaustive()
    }
}

impl Default for Win32NetworkBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Win32NetworkBackend {
    /// Creates a live Windows backend. The dedicated COM worker thread is spawned lazily
    /// on the first ICS request.
    pub const fn new() -> Self {
        Self {
            dns: Win32DnsBackend::new(),
            ics: Mutex::new(None),
        }
    }

    fn with_ics<T>(
        &self,
        op: impl FnOnce(&IcsClient) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let mut guard = self.ics.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(IcsClient::spawn()?);
        }
        let Some(client) = guard.as_ref() else {
            return Err(BackendError::ChannelClosed {
                component: "ics_com_worker",
            });
        };
        op(client)
    }
}

impl NetworkBackend for Win32NetworkBackend {
    fn list_adapters(&self) -> Result<Vec<AdapterInfo>, BackendError> {
        self.dns.list_adapters()
    }

    fn get_ics_state(&self) -> Result<IcsState, BackendError> {
        let adapters = self.dns.list_adapters().unwrap_or_default();
        self.with_ics(|client| client.query_state(&adapters))
    }

    fn get_adapter_dns_config(
        &self,
        adapter: &AdapterId,
    ) -> Result<AdapterDnsConfig, BackendError> {
        self.dns.get_adapter_dns_config(adapter)
    }

    fn apply_adapter_dns_config(
        &self,
        adapter: &AdapterId,
        config: &AdapterDnsConfig,
    ) -> Result<(), BackendError> {
        self.dns.apply_adapter_dns_config(adapter, config)
    }

    fn apply_dns(&self, adapter: &AdapterId, profile: &DnsProfile) -> Result<(), BackendError> {
        self.dns.apply_dns(adapter, profile)
    }

    fn flush_dns(&self) -> Result<(), BackendError> {
        self.dns.flush_dns()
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
        self.with_ics(|client| client.enable_sharing(&public_adapter.guid, &private_adapter.guid))
    }

    fn disable_ics(&self) -> Result<(), BackendError> {
        self.with_ics(IcsClient::disable_all_sharing)
    }

    fn reset_adapter(
        &self,
        adapter: &AdapterId,
        restart_wait_ms: u64,
        revert_timeout_secs: Option<u64>,
    ) -> Result<(), BackendError> {
        crate::system::bounce_adapter_with_recovery(adapter, restart_wait_ms, revert_timeout_secs)
    }
}

enum IcsCommand {
    QueryState {
        reply: SyncSender<Result<Vec<RawIcsEntry>, BackendError>>,
    },
    EnableSharing {
        public_guid: String,
        private_guid: String,
        reply: SyncSender<Result<(), BackendError>>,
    },
    DisableAll {
        reply: SyncSender<Result<(), BackendError>>,
    },
}

#[derive(Debug)]
struct RawIcsEntry {
    guid: String,
    name: String,
    role: IcsRole,
}

/// Safe handle to the dedicated COM ICS worker thread.
///
/// No raw COM interface pointer ever crosses thread boundaries.
pub struct IcsClient {
    tx: Option<SyncSender<IcsCommand>>,
    worker: Option<JoinHandle<()>>,
}

impl fmt::Debug for IcsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IcsClient").finish_non_exhaustive()
    }
}

impl IcsClient {
    /// Spawns the dedicated MTA COM worker thread for `INetSharingManager`.
    pub fn spawn() -> Result<Self, BackendError> {
        let (tx, rx) = mpsc::sync_channel::<IcsCommand>(ICS_CHANNEL_CAPACITY);
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), BackendError>>(1);

        let worker = thread::Builder::new()
            .name("nettoggle-com-ics".to_owned())
            .spawn(move || com_worker_loop(rx, ready_tx))
            .map_err(|err| BackendError::Win32 {
                operation: "spawn COM worker thread",
                target: "nettoggle-com-ics".to_owned(),
                code: u32::try_from(err.raw_os_error().unwrap_or(0)).unwrap_or(0),
                message: err.to_string(),
            })?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                tx: Some(tx),
                worker: Some(worker),
            }),
            Ok(Err(err)) => {
                drop(tx);
                let _ = worker.join();
                Err(err)
            }
            Err(_) => {
                drop(tx);
                let _ = worker.join();
                Err(BackendError::ChannelClosed {
                    component: "ics_com_worker_init",
                })
            }
        }
    }

    /// Queries the current ICS sharing state, enriching entries with matching [`AdapterId`]s.
    pub fn query_state(&self, known_adapters: &[AdapterInfo]) -> Result<IcsState, BackendError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.send(IcsCommand::QueryState { reply: reply_tx })?;
        let raw_entries = reply_rx.recv().map_err(|_| BackendError::ChannelClosed {
            component: "ics_com_worker",
        })??;

        let mut entries = Vec::with_capacity(raw_entries.len());
        for raw in raw_entries {
            let adapter_id = known_adapters
                .iter()
                .find(|info| info.id.guid == raw.guid)
                .map(|info| info.id.clone())
                .unwrap_or(AdapterId {
                    luid: 0,
                    guid: raw.guid.clone(),
                    if_index: 0,
                    ipv6_if_index: 0,
                });
            entries.push(IcsEntry {
                adapter_id,
                friendly_name: raw.name,
                role: raw.role,
            });
        }

        Ok(IcsState {
            service_available: true,
            entries,
        })
    }

    /// Enables ICS from `public_guid` to `private_guid` with partial-failure rollback.
    pub fn enable_sharing(
        &self,
        public_guid: &str,
        private_guid: &str,
    ) -> Result<(), BackendError> {
        let pub_norm = normalize_guid(public_guid)?;
        let priv_norm = normalize_guid(private_guid)?;
        if pub_norm == priv_norm {
            return Err(BackendError::InvalidInput {
                field: "ics_adapters",
                detail: "public and private ICS adapters must be distinct".to_owned(),
            });
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.send(IcsCommand::EnableSharing {
            public_guid: pub_norm,
            private_guid: priv_norm,
            reply: reply_tx,
        })?;
        reply_rx.recv().map_err(|_| BackendError::ChannelClosed {
            component: "ics_com_worker",
        })?
    }

    /// Disables ICS on every currently shared connection.
    pub fn disable_all_sharing(&self) -> Result<(), BackendError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.send(IcsCommand::DisableAll { reply: reply_tx })?;
        reply_rx.recv().map_err(|_| BackendError::ChannelClosed {
            component: "ics_com_worker",
        })?
    }

    fn send(&self, cmd: IcsCommand) -> Result<(), BackendError> {
        let Some(tx) = self.tx.as_ref() else {
            return Err(BackendError::ChannelClosed {
                component: "ics_com_worker",
            });
        };
        tx.send(cmd).map_err(|_| BackendError::ChannelClosed {
            component: "ics_com_worker",
        })
    }
}

impl Drop for IcsClient {
    fn drop(&mut self) {
        // Closing the sender signals the COM worker to release COM objects and call `CoUninitialize`.
        drop(self.tx.take());
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

/// RAII guard pairing `CoInitializeEx` with `CoUninitialize` on the same thread.
struct ComApartmentGuard {
    should_uninitialize: bool,
}

impl ComApartmentGuard {
    fn init_mta() -> Result<Self, BackendError> {
        // SAFETY: Called once on the dedicated ICS worker thread before creating COM objects.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninitialize: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            // Thread already initialized in another apartment mode; do not uninitialize it.
            Ok(Self {
                should_uninitialize: false,
            })
        } else {
            Err(classify_ics_hresult(
                "CoInitializeEx",
                "COM MTA",
                hr.0,
                hr.message(),
            ))
        }
    }
}

impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        if self.should_uninitialize {
            // SAFETY: Matches a succeeding `CoInitializeEx` on this exact worker thread,
            // and runs strictly after all COM interface wrappers have been dropped.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// RAII owner for a COM `VARIANT` cleared via `VariantClear`.
struct VariantGuard(VARIANT);

impl VariantGuard {
    fn new() -> Self {
        Self(VARIANT::default())
    }
}

impl Drop for VariantGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an initialized `VARIANT` cleared exactly once here.
        let _ = unsafe { VariantClear(&mut self.0) };
    }
}

fn com_worker_loop(rx: mpsc::Receiver<IcsCommand>, ready_tx: SyncSender<Result<(), BackendError>>) {
    let com_guard = match ComApartmentGuard::init_mta() {
        Ok(guard) => guard,
        Err(err) => {
            let _ = ready_tx.send(Err(err));
            return;
        }
    };
    let _ = ready_tx.send(Ok(()));

    let mut manager: Option<INetSharingManager> = None;

    while let Ok(cmd) = rx.recv() {
        match cmd {
            IcsCommand::QueryState { reply } => {
                let res = with_manager(&mut manager, query_all_connections);
                let _ = reply.send(res);
            }
            IcsCommand::EnableSharing {
                public_guid,
                private_guid,
                reply,
            } => {
                let res = with_manager(&mut manager, |mgr| {
                    enable_sharing_pair(mgr, &public_guid, &private_guid)
                });
                let _ = reply.send(res);
            }
            IcsCommand::DisableAll { reply } => {
                let res = with_manager(&mut manager, disable_all_connections);
                let _ = reply.send(res);
            }
        }
    }

    // Explicitly drop all COM interface pointers before `com_guard` invokes `CoUninitialize`.
    drop(manager);
    drop(com_guard);
}

fn with_manager<T>(
    slot: &mut Option<INetSharingManager>,
    op: impl FnOnce(&INetSharingManager) -> Result<T, BackendError>,
) -> Result<T, BackendError> {
    if slot.is_none() {
        // SAFETY: Executed solely on the COM-initialized worker thread.
        let created: INetSharingManager =
            unsafe { CoCreateInstance(&NetSharingManager, None, CLSCTX_ALL) }.map_err(|err| {
                classify_ics_hresult(
                    "CoCreateInstance(NetSharingManager)",
                    "HNetCfg.HNetShare",
                    err.code().0,
                    err.message(),
                )
            })?;
        *slot = Some(created);
    }

    let Some(mgr) = slot.as_ref() else {
        return Err(BackendError::ChannelClosed {
            component: "ics_manager",
        });
    };
    let result = op(mgr);
    if should_reset_manager(&result) {
        *slot = None;
    }
    result
}

fn should_reset_manager<T>(result: &Result<T, BackendError>) -> bool {
    matches!(
        result,
        Err(BackendError::HResult { code, .. })
            if *code == HR_RPC_S_SERVER_UNAVAILABLE || *code == HR_RPC_E_DISCONNECTED
    ) || matches!(result, Err(BackendError::SharedAccessUnavailable { .. }))
}

struct EnumeratedConnection {
    guid: String,
    name: String,
    role: IcsRole,
    config: INetSharingConfiguration,
}

fn enumerate_connections(
    manager: &INetSharingManager,
) -> Result<Vec<EnumeratedConnection>, BackendError> {
    // SAFETY: Valid COM interface pointer on the initialized worker thread.
    let installed = unsafe { manager.SharingInstalled() }.map_err(|err| {
        classify_ics_hresult(
            "INetSharingManager::SharingInstalled",
            "ICS",
            err.code().0,
            err.message(),
        )
    })?;
    if installed.0 == 0 {
        return Err(BackendError::SharedAccessUnavailable {
            operation: "INetSharingManager::SharingInstalled",
            detail: "Internet Connection Sharing is not installed or is disabled by policy"
                .to_owned(),
        });
    }

    // SAFETY: Valid COM interface pointer on the initialized worker thread.
    let collection = unsafe { manager.EnumEveryConnection() }.map_err(|err| {
        classify_ics_hresult(
            "INetSharingManager::EnumEveryConnection",
            "ICS",
            err.code().0,
            err.message(),
        )
    })?;
    // SAFETY: `collection` is a live COM `INetSharingEveryConnectionCollection` owned by this thread.
    let enum_unk = unsafe { collection._NewEnum() }.map_err(|err| {
        classify_ics_hresult(
            "INetSharingEveryConnectionCollection::_NewEnum",
            "ICS",
            err.code().0,
            err.message(),
        )
    })?;
    let enumerator: IEnumNetSharingEveryConnection = enum_unk.cast().map_err(|err| {
        classify_ics_hresult(
            "QueryInterface(IEnumNetSharingEveryConnection)",
            "ICS",
            err.code().0,
            err.message(),
        )
    })?;

    let mut connections = Vec::new();
    for _ in 0..MAX_ICS_CONNECTIONS {
        let mut variant = VariantGuard::new();
        let mut fetched = 0u32;
        // SAFETY: `variant.0` is initialized and cleared automatically on drop.
        unsafe { enumerator.Next(std::slice::from_mut(&mut variant.0), &mut fetched) }.map_err(
            |err| {
                classify_ics_hresult(
                    "IEnumNetSharingEveryConnection::Next",
                    "ICS",
                    err.code().0,
                    err.message(),
                )
            },
        )?;
        // `S_FALSE` maps to `Ok(())` with `fetched == 0`.
        if fetched == 0 {
            break;
        }

        let Some(conn) = extract_net_connection(&variant.0) else {
            continue;
        };

        // SAFETY: `conn` is a live `INetConnection` COM reference owned by this thread.
        let props = unsafe { manager.get_NetConnectionProps(&conn) }.map_err(|err| {
            classify_ics_hresult(
                "INetSharingManager::get_NetConnectionProps",
                "ICS connection",
                err.code().0,
                err.message(),
            )
        })?;
        // SAFETY: `props` is a live `INetConnectionProps` COM reference owned by this thread.
        let raw_guid = unsafe { props.Guid() }.map_err(|err| {
            classify_ics_hresult(
                "INetConnectionProps::Guid",
                "ICS connection",
                err.code().0,
                err.message(),
            )
        })?;
        let guid_str =
            String::try_from(&raw_guid).map_err(|err| BackendError::Utf16Conversion {
                field: "INetConnectionProps::Guid",
                detail: err.to_string(),
            })?;
        let guid = normalize_guid(&guid_str)?;

        // SAFETY: `props` is a live `INetConnectionProps` COM reference owned by this thread.
        let name = unsafe { props.Name() }
            .ok()
            .and_then(|b| String::try_from(&b).ok())
            .unwrap_or_else(|| guid.clone());

        // SAFETY: `manager` and `conn` are live COM references owned by this MTA worker thread.
        let config = unsafe { manager.get_INetSharingConfigurationForINetConnection(&conn) }
            .map_err(|err| {
                classify_ics_hresult(
                    "INetSharingManager::get_INetSharingConfigurationForINetConnection",
                    &guid,
                    err.code().0,
                    err.message(),
                )
            })?;

        // SAFETY: `config` is a live `INetSharingConfiguration` COM reference owned by this thread.
        let enabled = unsafe { config.SharingEnabled() }.map_err(|err| {
            classify_ics_hresult(
                "INetSharingConfiguration::SharingEnabled",
                &guid,
                err.code().0,
                err.message(),
            )
        })?;

        let role = if enabled.0 != 0 {
            // SAFETY: `config` is a live `INetSharingConfiguration` COM reference owned by this thread.
            let sharing_type = unsafe { config.SharingConnectionType() }.map_err(|err| {
                classify_ics_hresult(
                    "INetSharingConfiguration::SharingConnectionType",
                    &guid,
                    err.code().0,
                    err.message(),
                )
            })?;
            map_sharing_type(sharing_type)
        } else {
            IcsRole::None
        };

        connections.push(EnumeratedConnection {
            guid,
            name,
            role,
            config,
        });
    }

    Ok(connections)
}

fn extract_net_connection(variant: &VARIANT) -> Option<INetConnection> {
    // SAFETY: Reading `vt` is always valid for an initialized `VARIANT`.
    let vt = unsafe { variant.Anonymous.Anonymous.vt };
    if vt != VT_UNKNOWN && vt != VT_DISPATCH {
        return None;
    }
    // SAFETY: `vt` verified as `VT_UNKNOWN` or `VT_DISPATCH`; cloning keeps `VariantClear`
    // responsible for the variant's own COM refcount.
    let unknown: Option<IUnknown> =
        unsafe { (*variant.Anonymous.Anonymous.Anonymous.punkVal).clone() };
    unknown.and_then(|unk| unk.cast::<INetConnection>().ok())
}

fn query_all_connections(manager: &INetSharingManager) -> Result<Vec<RawIcsEntry>, BackendError> {
    let conns = enumerate_connections(manager)?;
    Ok(conns
        .into_iter()
        .map(|conn| RawIcsEntry {
            guid: conn.guid,
            name: conn.name,
            role: conn.role,
        })
        .collect())
}

fn enable_sharing_pair(
    manager: &INetSharingManager,
    public_guid: &str,
    private_guid: &str,
) -> Result<(), BackendError> {
    let connections = enumerate_connections(manager)?;
    let public_conn = connections
        .iter()
        .find(|conn| conn.guid == public_guid)
        .ok_or_else(|| BackendError::AdapterNotFound {
            selector: public_guid.to_owned(),
        })?;
    let private_conn = connections
        .iter()
        .find(|conn| conn.guid == private_guid)
        .ok_or_else(|| BackendError::AdapterNotFound {
            selector: private_guid.to_owned(),
        })?;

    if public_conn.role == IcsRole::Public && private_conn.role == IcsRole::Private {
        tracing::info!(
            public_guid = %public_guid,
            private_guid = %private_guid,
            "ICS sharing pair is already active"
        );
        return Ok(());
    }

    // Track prior roles so we can revert on partial failure.
    let mut prior_roles: Vec<(&EnumeratedConnection, IcsRole)> = Vec::new();
    for conn in &connections {
        if conn.role != IcsRole::None {
            prior_roles.push((conn, conn.role));
        }
    }

    // Disable conflicting existing roles before establishing the new pair.
    for (conn, role) in &prior_roles {
        tracing::debug!(
            guid = %conn.guid,
            name = %conn.name,
            previous_role = ?role,
            "disabling prior ICS role before switching pair"
        );
        disable_one(&conn.config, &conn.guid)?;
    }

    // Step 1: Enable PUBLIC on the internet-facing adapter.
    if let Err(err) = enable_one(
        &public_conn.config,
        &public_conn.guid,
        ICSSHARINGTYPE_PUBLIC,
    ) {
        restore_prior_roles(&prior_roles);
        return Err(err);
    }

    // Step 2: Enable PRIVATE on the shared downstream adapter.
    // On failure, immediately revert PUBLIC so Windows is never left half-shared.
    if let Err(err) = enable_one(
        &private_conn.config,
        &private_conn.guid,
        ICSSHARINGTYPE_PRIVATE,
    ) {
        tracing::warn!(
            public_guid = %public_conn.guid,
            private_guid = %private_conn.guid,
            error = %err,
            "enabling ICS PRIVATE failed; reverting PUBLIC and prior ICS state"
        );
        if let Err(revert_err) = disable_one(&public_conn.config, &public_conn.guid) {
            tracing::error!(
                public_guid = %public_conn.guid,
                error = %revert_err,
                "failed to revert ICS PUBLIC flag after partial failure"
            );
        }
        restore_prior_roles(&prior_roles);
        return Err(err);
    }

    tracing::info!(
        public_name = %public_conn.name,
        public_guid = %public_conn.guid,
        private_name = %private_conn.name,
        private_guid = %private_conn.guid,
        "enabled ICS sharing pair"
    );
    Ok(())
}

fn disable_all_connections(manager: &INetSharingManager) -> Result<(), BackendError> {
    let connections = enumerate_connections(manager)?;
    let mut first_error: Option<BackendError> = None;
    let mut disabled_count = 0usize;

    for conn in &connections {
        if conn.role == IcsRole::None {
            continue;
        }
        match disable_one(&conn.config, &conn.guid) {
            Ok(()) => {
                disabled_count = disabled_count.saturating_add(1);
                tracing::info!(
                    name = %conn.name,
                    guid = %conn.guid,
                    previous_role = ?conn.role,
                    "disabled ICS sharing on adapter"
                );
            }
            Err(err) => {
                tracing::error!(
                    name = %conn.name,
                    guid = %conn.guid,
                    error = %err,
                    "failed to disable ICS sharing on adapter"
                );
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
    }

    if let Some(err) = first_error {
        Err(err)
    } else {
        tracing::info!(disabled_count, "ICS disable completed cleanly");
        Ok(())
    }
}

fn enable_one(
    config: &INetSharingConfiguration,
    guid: &str,
    sharing_type: SHARINGCONNECTIONTYPE,
) -> Result<(), BackendError> {
    // SAFETY: `config` is a valid COM object owned by the current worker thread.
    unsafe { config.EnableSharing(sharing_type) }.map_err(|err| {
        classify_ics_hresult(
            "INetSharingConfiguration::EnableSharing",
            guid,
            err.code().0,
            err.message(),
        )
    })
}

fn disable_one(config: &INetSharingConfiguration, guid: &str) -> Result<(), BackendError> {
    // SAFETY: `config` is a valid COM object owned by the current worker thread.
    unsafe { config.DisableSharing() }.map_err(|err| {
        classify_ics_hresult(
            "INetSharingConfiguration::DisableSharing",
            guid,
            err.code().0,
            err.message(),
        )
    })
}

fn restore_prior_roles(prior_roles: &[(&EnumeratedConnection, IcsRole)]) {
    for (conn, role) in prior_roles {
        let sharing_type = match role {
            IcsRole::Public => ICSSHARINGTYPE_PUBLIC,
            IcsRole::Private => ICSSHARINGTYPE_PRIVATE,
            IcsRole::None => continue,
        };
        if let Err(err) = enable_one(&conn.config, &conn.guid, sharing_type) {
            tracing::error!(
                guid = %conn.guid,
                role = ?role,
                error = %err,
                "failed to restore prior ICS role during rollback"
            );
        }
    }
}

fn map_sharing_type(sharing_type: SHARINGCONNECTIONTYPE) -> IcsRole {
    if sharing_type == ICSSHARINGTYPE_PUBLIC {
        IcsRole::Public
    } else if sharing_type == ICSSHARINGTYPE_PRIVATE {
        IcsRole::Private
    } else {
        IcsRole::None
    }
}

/// Maps COM `HRESULT` failures from `HNetCfg` / ICS into actionable [`BackendError`] variants.
pub fn classify_ics_hresult(
    operation: &'static str,
    target: impl Into<String>,
    code: i32,
    message: impl Into<String>,
) -> BackendError {
    let target = target.into();
    let message = message.into();
    match code {
        HR_ERROR_SERVICE_DISABLED => BackendError::SharedAccessUnavailable {
            operation,
            detail: format!("`SharedAccess` service is disabled (HRESULT {code:#010x})"),
        },
        HR_ERROR_SERVICE_NOT_ACTIVE => BackendError::SharedAccessUnavailable {
            operation,
            detail: format!("`SharedAccess` service is not running (HRESULT {code:#010x})"),
        },
        HR_ERROR_SERVICE_REQUEST_TIMEOUT => BackendError::SharedAccessUnavailable {
            operation,
            detail: format!("`SharedAccess` service timed out starting (HRESULT {code:#010x})"),
        },
        HR_REGDB_E_CLASSNOTREG => BackendError::SharedAccessUnavailable {
            operation,
            detail: format!(
                "ICS COM class `HNetCfg.HNetShare` is not registered (HRESULT {code:#010x})"
            ),
        },
        HR_RPC_S_SERVER_UNAVAILABLE => BackendError::SharedAccessUnavailable {
            operation,
            detail: format!("ICS/SharedAccess RPC endpoint is unavailable (HRESULT {code:#010x})"),
        },
        HR_ERROR_NOT_SUPPORTED => BackendError::HResult {
            operation,
            target,
            code,
            message: format!(
                "{message} (this adapter may be incompatible with ICS or owned by a virtual switch)"
            ),
        },
        _ => BackendError::from_hresult(operation, target, code, message),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn classify_ics_hresult_maps_access_denied_and_shared_access_errors() {
        let denied =
            classify_ics_hresult("EnableSharing", "eth0", 0x8007_0005_u32 as i32, "denied");
        assert!(matches!(denied, BackendError::AccessDenied { .. }));

        for hr in [
            HR_ERROR_SERVICE_DISABLED,
            HR_ERROR_SERVICE_NOT_ACTIVE,
            HR_ERROR_SERVICE_REQUEST_TIMEOUT,
            HR_REGDB_E_CLASSNOTREG,
            HR_RPC_S_SERVER_UNAVAILABLE,
        ] {
            let err = classify_ics_hresult("EnumEveryConnection", "ICS", hr, "svc error");
            assert!(matches!(err, BackendError::SharedAccessUnavailable { .. }));
            assert!(err.to_string().contains("SharedAccess"));
        }

        let not_supported =
            classify_ics_hresult("EnableSharing", "vSwitch", HR_ERROR_NOT_SUPPORTED, "nope");
        assert!(matches!(not_supported, BackendError::HResult { .. }));
        assert!(not_supported.to_string().contains("virtual switch"));
    }

    #[test]
    fn map_sharing_type_decodes_public_and_private() {
        assert_eq!(map_sharing_type(ICSSHARINGTYPE_PUBLIC), IcsRole::Public);
        assert_eq!(map_sharing_type(ICSSHARINGTYPE_PRIVATE), IcsRole::Private);
    }

    #[test]
    fn ics_client_rejects_identical_public_and_private_guids() {
        // Test through Win32NetworkBackend before spawning COM worker thread.
        let backend = Win32NetworkBackend::new();
        let id = AdapterId::new(1, "11111111-2222-3333-4444-555555555551", 1, 1).unwrap();
        let err = backend.enable_ics(&id, &id).unwrap_err();
        assert!(matches!(err, BackendError::InvalidInput { .. }));
    }
}
