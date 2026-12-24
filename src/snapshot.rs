//! Pre-mutation network state snapshots, atomic persistence, diffing, and rollback planning.
//!
//! Pure module with zero Windows API calls.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::traits::{
    AdapterDnsConfig, AdapterId, AdapterInfo, BackendError, IcsRole, IcsState, NetworkBackend,
    OperationalStatus,
};

/// Current on-disk snapshot schema version.
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Errors produced when saving, loading, or validating snapshots.
#[derive(Debug, Error)]
pub enum SnapshotError {
    /// Failed to determine `%APPDATA%` for the default snapshot location.
    #[error("Could not determine snapshot path: {0}")]
    MissingAppData(&'static str),
    /// Filesystem I/O failure while persisting or reading a snapshot.
    #[error("Snapshot I/O error at `{path}`: {source}")]
    Io {
        /// File or directory path involved in the error.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// JSON serialization or deserialization failure.
    #[error("Snapshot JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Unsupported snapshot schema version on disk.
    #[error("Unsupported snapshot schema version {found}; expected {expected}")]
    UnsupportedVersion {
        /// Version read from the snapshot file.
        found: u32,
        /// Version supported by this binary.
        expected: u32,
    },
    /// Error querying or restoring adapter state through a [`NetworkBackend`].
    #[error(transparent)]
    Backend(#[from] BackendError),
}

/// Captured pre-mutation state for a single network adapter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdapterSnapshot {
    /// Stable adapter identifier (`NET_LUID` and normalized GUID).
    pub id: AdapterId,
    /// Friendly name recorded for display context.
    pub friendly_name: String,
    /// Operational status recorded prior to mutation.
    pub status: OperationalStatus,
    /// Active DNS servers observed via `GetAdaptersAddresses`.
    pub active_dns_servers: Vec<IpAddr>,
    /// Exact per-family configured DNS settings (DHCP vs static).
    pub dns_config: AdapterDnsConfig,
}

/// Complete pre-change network snapshot written atomically before mutations.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// On-disk schema version.
    pub schema_version: u32,
    /// Unix timestamp in seconds when the snapshot was captured.
    pub created_at_unix_secs: u64,
    /// Operation that triggered this snapshot.
    pub reason: String,
    /// Captured adapter states.
    pub adapters: Vec<AdapterSnapshot>,
    /// Captured Windows ICS state (default/unavailable when ICS backend is not wired).
    pub ics_state: IcsState,
}

/// Describes a single change detected between two [`Snapshot`] values.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case")]
pub enum SnapshotDiff {
    /// An adapter was present only in the `after` snapshot.
    AdapterAdded {
        /// Identifier of the added adapter.
        id: AdapterId,
        /// Friendly name of the added adapter.
        friendly_name: String,
    },
    /// An adapter was present only in the `before` snapshot.
    AdapterRemoved {
        /// Identifier of the removed adapter.
        id: AdapterId,
        /// Friendly name of the removed adapter.
        friendly_name: String,
    },
    /// An adapter's configured per-family DNS settings changed.
    DnsChanged {
        /// Identifier of the changed adapter.
        id: AdapterId,
        /// Friendly name of the changed adapter.
        friendly_name: String,
        /// DNS configuration before the change.
        before: AdapterDnsConfig,
        /// DNS configuration after the change.
        after: AdapterDnsConfig,
    },
    /// An adapter's operational status changed.
    StatusChanged {
        /// Identifier of the changed adapter.
        id: AdapterId,
        /// Friendly name of the changed adapter.
        friendly_name: String,
        /// Status before the change.
        before: OperationalStatus,
        /// Status after the change.
        after: OperationalStatus,
    },
    /// An adapter's ICS sharing role changed.
    IcsRoleChanged {
        /// Identifier of the changed adapter.
        id: AdapterId,
        /// Friendly name of the changed adapter.
        friendly_name: String,
        /// Previous ICS role.
        before: IcsRole,
        /// New ICS role.
        after: IcsRole,
    },
}

/// Single DNS restoration action planned from a [`Snapshot`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsRestoreEntry {
    /// Target adapter identifier.
    pub adapter_id: AdapterId,
    /// Friendly name captured alongside the stable ID.
    pub friendly_name: String,
    /// Exact per-family DNS configuration to restore.
    pub target: AdapterDnsConfig,
}

/// Returns the default snapshot path: `%APPDATA%\NetToggle\snapshots\last.json`.
pub fn default_snapshot_path() -> Result<PathBuf, SnapshotError> {
    let appdata = env::var_os("APPDATA").ok_or(SnapshotError::MissingAppData(
        "APPDATA environment variable is not set",
    ))?;
    Ok(PathBuf::from(appdata)
        .join("NetToggle")
        .join("snapshots")
        .join("last.json"))
}

/// Returns the immutable initial backup path placed alongside `last_snapshot_path`.
pub fn initial_snapshot_path_for(last_snapshot_path: &Path) -> PathBuf {
    let parent = last_snapshot_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join("initial.json")
}

/// Returns the default immutable initial backup path: `%APPDATA%\NetToggle\snapshots\initial.json`.
pub fn default_initial_snapshot_path() -> Result<PathBuf, SnapshotError> {
    Ok(initial_snapshot_path_for(&default_snapshot_path()?))
}

/// Saves `snapshot` to the sibling `initial.json` file **only if it does not already exist**.
///
/// Returns `Ok(true)` when a new initial backup was created, or `Ok(false)` when preserved.
pub fn ensure_initial_snapshot(
    last_snapshot_path: &Path,
    snapshot: &Snapshot,
) -> Result<bool, SnapshotError> {
    let initial_path = initial_snapshot_path_for(last_snapshot_path);
    if initial_path.exists() {
        return Ok(false);
    }
    save_snapshot_atomic(&initial_path, snapshot)?;
    Ok(true)
}

/// Captures the immutable initial backup (if missing) and updates `last_snapshot_path`.
pub fn save_mutation_snapshots(
    last_snapshot_path: &Path,
    snapshot: &Snapshot,
) -> Result<bool, SnapshotError> {
    let created_initial = ensure_initial_snapshot(last_snapshot_path, snapshot)?;
    save_snapshot_atomic(last_snapshot_path, snapshot)?;
    Ok(created_initial)
}

/// Captures a live [`Snapshot`] of all adapters (and ICS state if available) via `backend`.
pub fn capture_snapshot(
    backend: &dyn NetworkBackend,
    reason: impl Into<String>,
) -> Result<Snapshot, SnapshotError> {
    let adapters_info = backend.list_adapters()?;
    let adapters = capture_adapters(backend, &adapters_info)?;
    let ics_state = match backend.get_ics_state() {
        Ok(state) => state,
        Err(BackendError::NotImplemented { .. }) => IcsState::default(),
        Err(err) => {
            tracing::warn!(error = %err, "could not capture ICS state into snapshot");
            IcsState::default()
        }
    };

    Ok(Snapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        created_at_unix_secs: current_unix_secs(),
        reason: reason.into(),
        adapters,
        ics_state,
    })
}

/// Captures a [`Snapshot`] focused on the specified adapters (used before single-adapter writes).
pub fn capture_for_adapters(
    backend: &dyn NetworkBackend,
    targets: &[AdapterInfo],
    reason: impl Into<String>,
) -> Result<Snapshot, SnapshotError> {
    let adapters = capture_adapters(backend, targets)?;
    let ics_state = match backend.get_ics_state() {
        Ok(state) => state,
        Err(_) => IcsState::default(),
    };
    Ok(Snapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        created_at_unix_secs: current_unix_secs(),
        reason: reason.into(),
        adapters,
        ics_state,
    })
}

fn capture_adapters(
    backend: &dyn NetworkBackend,
    infos: &[AdapterInfo],
) -> Result<Vec<AdapterSnapshot>, SnapshotError> {
    let mut snapshots = Vec::with_capacity(infos.len());
    for info in infos {
        let dns_config = backend.get_adapter_dns_config(&info.id)?;
        snapshots.push(AdapterSnapshot {
            id: info.id.clone(),
            friendly_name: info.friendly_name.clone(),
            status: info.status,
            active_dns_servers: info.dns_servers.clone(),
            dns_config,
        });
    }
    Ok(snapshots)
}

/// Persists `snapshot` atomically by writing and syncing a temp file in the same
/// directory, then renaming it over `path`.
pub fn save_snapshot_atomic(path: &Path, snapshot: &Snapshot) -> Result<(), SnapshotError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| SnapshotError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    let payload = serde_json::to_vec_pretty(snapshot)?;
    let (temp_path, mut temp_file) = create_unique_temp_file(parent, path)?;

    let write_result = (|| -> Result<(), std::io::Error> {
        temp_file.write_all(&payload)?;
        temp_file.flush()?;
        temp_file.sync_all()?;
        Ok(())
    })();

    drop(temp_file);

    if let Err(source) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(SnapshotError::Io {
            path: temp_path,
            source,
        });
    }

    if let Err(source) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(SnapshotError::Io {
            path: path.to_path_buf(),
            source,
        });
    }

    Ok(())
}

fn create_unique_temp_file(parent: &Path, target: &Path) -> Result<(PathBuf, File), SnapshotError> {
    let stem = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("snapshot.json");
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    for attempt in 0..8u32 {
        let candidate = parent.join(format!(".{stem}.tmp.{pid}.{nanos}.{attempt}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(SnapshotError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }

    Err(SnapshotError::Io {
        path: parent.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate unique temp file for atomic snapshot write",
        ),
    })
}

/// Loads and validates a [`Snapshot`] JSON file from `path`.
pub fn load_snapshot(path: &Path) -> Result<Snapshot, SnapshotError> {
    let bytes = fs::read(path).map_err(|source| SnapshotError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let snapshot: Snapshot = serde_json::from_slice(&bytes)?;
    if snapshot.schema_version != SNAPSHOT_SCHEMA_VERSION {
        return Err(SnapshotError::UnsupportedVersion {
            found: snapshot.schema_version,
            expected: SNAPSHOT_SCHEMA_VERSION,
        });
    }
    Ok(snapshot)
}

/// Computes structural differences between two snapshots matched strictly by [`AdapterId`].
pub fn diff_snapshots(before: &Snapshot, after: &Snapshot) -> Vec<SnapshotDiff> {
    let mut diffs = Vec::new();
    let before_map: BTreeMap<(&str, u64), &AdapterSnapshot> = before
        .adapters
        .iter()
        .map(|entry| ((entry.id.guid.as_str(), entry.id.luid), entry))
        .collect();
    let after_map: BTreeMap<(&str, u64), &AdapterSnapshot> = after
        .adapters
        .iter()
        .map(|entry| ((entry.id.guid.as_str(), entry.id.luid), entry))
        .collect();

    for (key, old_entry) in &before_map {
        match after_map.get(key) {
            None => diffs.push(SnapshotDiff::AdapterRemoved {
                id: old_entry.id.clone(),
                friendly_name: old_entry.friendly_name.clone(),
            }),
            Some(new_entry) => {
                if old_entry.dns_config != new_entry.dns_config {
                    diffs.push(SnapshotDiff::DnsChanged {
                        id: old_entry.id.clone(),
                        friendly_name: old_entry.friendly_name.clone(),
                        before: old_entry.dns_config.clone(),
                        after: new_entry.dns_config.clone(),
                    });
                }
                if old_entry.status != new_entry.status {
                    diffs.push(SnapshotDiff::StatusChanged {
                        id: old_entry.id.clone(),
                        friendly_name: old_entry.friendly_name.clone(),
                        before: old_entry.status,
                        after: new_entry.status,
                    });
                }
            }
        }
    }

    for (key, new_entry) in &after_map {
        if !before_map.contains_key(key) {
            diffs.push(SnapshotDiff::AdapterAdded {
                id: new_entry.id.clone(),
                friendly_name: new_entry.friendly_name.clone(),
            });
        }
    }

    let before_ics: BTreeMap<(&str, u64), (&AdapterId, &str, IcsRole)> = before
        .ics_state
        .entries
        .iter()
        .map(|e| {
            (
                (e.adapter_id.guid.as_str(), e.adapter_id.luid),
                (&e.adapter_id, e.friendly_name.as_str(), e.role),
            )
        })
        .collect();
    let after_ics: BTreeMap<(&str, u64), (&AdapterId, &str, IcsRole)> = after
        .ics_state
        .entries
        .iter()
        .map(|e| {
            (
                (e.adapter_id.guid.as_str(), e.adapter_id.luid),
                (&e.adapter_id, e.friendly_name.as_str(), e.role),
            )
        })
        .collect();

    for (key, (id, name, old_role)) in &before_ics {
        let new_role = after_ics
            .get(key)
            .map(|(_, _, role)| *role)
            .unwrap_or(IcsRole::None);
        if *old_role != new_role {
            diffs.push(SnapshotDiff::IcsRoleChanged {
                id: (*id).clone(),
                friendly_name: (*name).to_owned(),
                before: *old_role,
                after: new_role,
            });
        }
    }
    for (key, (id, name, new_role)) in &after_ics {
        if !before_ics.contains_key(key) && *new_role != IcsRole::None {
            diffs.push(SnapshotDiff::IcsRoleChanged {
                id: (*id).clone(),
                friendly_name: (*name).to_owned(),
                before: IcsRole::None,
                after: *new_role,
            });
        }
    }

    diffs
}

/// Builds the ordered list of per-adapter DNS restorations stored in `snapshot`.
pub fn build_dns_rollback_plan(snapshot: &Snapshot) -> Vec<DnsRestoreEntry> {
    snapshot
        .adapters
        .iter()
        .map(|entry| DnsRestoreEntry {
            adapter_id: entry.id.clone(),
            friendly_name: entry.friendly_name.clone(),
            target: entry.dns_config.clone(),
        })
        .collect()
}

/// Applies every DNS entry in `snapshot` via `backend` and flushes the resolver cache.
pub fn restore_dns_snapshot(
    backend: &dyn NetworkBackend,
    snapshot: &Snapshot,
) -> Result<usize, SnapshotError> {
    let plan = build_dns_rollback_plan(snapshot);
    let mut restored = 0usize;
    for entry in plan {
        tracing::info!(
            adapter = %entry.friendly_name,
            luid = format_args!("{:#018x}", entry.adapter_id.luid),
            guid = %entry.adapter_id.guid,
            target = ?entry.target,
            "restoring adapter DNS settings from snapshot"
        );
        backend.apply_adapter_dns_config(&entry.adapter_id, &entry.target)?;
        restored = restored.saturating_add(1);
    }
    if restored > 0 {
        backend.flush_dns()?;
    }
    Ok(restored)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::traits::{DnsFamilyConfig, DryRunBackend, IcsEntry, PlannedAction};
    use std::net::Ipv4Addr;

    fn temp_snapshot_file(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir()
            .join(format!(
                "nettoggle_rs_test_{label}_{}_{nanos}",
                std::process::id()
            ))
            .join("last.json")
    }

    #[test]
    fn atomic_save_and_load_roundtrip_without_leftover_temps() {
        let path = temp_snapshot_file("roundtrip");
        let backend = DryRunBackend::with_mock_adapters();
        let snap = capture_snapshot(&backend, "unit-test").unwrap();

        save_snapshot_atomic(&path, &snap).unwrap();
        let loaded = load_snapshot(&path).unwrap();
        assert_eq!(loaded, snap);

        // Overwrite atomically and confirm no `.tmp.` files remain.
        let mut updated = snap.clone();
        updated.reason = "overwrite".to_owned();
        save_snapshot_atomic(&path, &updated).unwrap();
        assert_eq!(load_snapshot(&path).unwrap().reason, "overwrite");

        let parent = path.parent().unwrap();
        let leftovers: Vec<_> = fs::read_dir(parent)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());

        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn ensure_initial_snapshot_never_overwrites_existing_backup() {
        let last_path = temp_snapshot_file("initial_immutable");
        let initial_path = initial_snapshot_path_for(&last_path);
        let backend = DryRunBackend::with_mock_adapters();
        let stock = capture_snapshot(&backend, "original-stock").unwrap();
        let later = capture_snapshot(&backend, "second-mutation").unwrap();

        assert!(save_mutation_snapshots(&last_path, &stock).unwrap());
        assert!(!save_mutation_snapshots(&last_path, &later).unwrap());

        assert_eq!(
            load_snapshot(&initial_path).unwrap().reason,
            "original-stock"
        );
        assert_eq!(load_snapshot(&last_path).unwrap().reason, "second-mutation");

        let _ = fs::remove_dir_all(last_path.parent().unwrap());
    }

    #[test]
    fn load_rejects_unsupported_schema_version() {
        let path = temp_snapshot_file("badver");
        let backend = DryRunBackend::with_mock_adapters();
        let mut snap = capture_snapshot(&backend, "bad").unwrap();
        snap.schema_version = 99;
        save_snapshot_atomic(&path, &snap).unwrap();

        assert!(matches!(
            load_snapshot(&path),
            Err(SnapshotError::UnsupportedVersion {
                found: 99,
                expected: 1
            })
        ));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn diff_detects_dns_status_and_ics_changes() {
        let backend = DryRunBackend::with_mock_adapters();
        let before = capture_snapshot(&backend, "before").unwrap();
        let mut after = before.clone();

        if let Some(first) = after.adapters.first_mut() {
            first.dns_config.ipv4 = DnsFamilyConfig::Static {
                servers: vec![Ipv4Addr::new(1, 1, 1, 1)],
            };
            first.status = OperationalStatus::Down;
            after.ics_state.entries.push(IcsEntry {
                adapter_id: first.id.clone(),
                friendly_name: first.friendly_name.clone(),
                role: IcsRole::Public,
            });
        }

        let diffs = diff_snapshots(&before, &after);
        assert!(
            diffs
                .iter()
                .any(|d| matches!(d, SnapshotDiff::DnsChanged { .. }))
        );
        assert!(
            diffs
                .iter()
                .any(|d| matches!(d, SnapshotDiff::StatusChanged { .. }))
        );
        assert!(
            diffs
                .iter()
                .any(|d| matches!(d, SnapshotDiff::IcsRoleChanged { .. }))
        );
    }

    #[test]
    fn restore_dns_snapshot_replays_configs_and_flushes_via_dry_run() {
        let backend = DryRunBackend::with_mock_adapters();
        let snap = capture_snapshot(&backend, "pre-dns").unwrap();
        let count = restore_dns_snapshot(&backend, &snap).unwrap();
        assert_eq!(count, 3);

        let actions = backend.recorded_actions();
        assert_eq!(actions.len(), 4);
        assert!(matches!(actions.last(), Some(PlannedAction::FlushDns)));
    }
}
