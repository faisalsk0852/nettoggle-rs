//! NetToggle RS entrypoint.
//!
//! Release builds run as a Windows GUI application (no console window on double-click).
//! When invoked with CLI flags (`--status`, `--watch`, `--apply-dns`, etc.), attaches
//! to the parent terminal so stdout/stderr remain fully usable.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Parser;
use nettoggle_rs::adapters::{DEFAULT_EVENT_CHANNEL_CAPACITY, LinkChangeMonitor};
use nettoggle_rs::config::{AppConfig, default_config_path};
use nettoggle_rs::dns_ping::{DEFAULT_DNS_PING_TIMEOUT, test_profile_latency};
use nettoggle_rs::ics::Win32NetworkBackend;
use nettoggle_rs::snapshot::{
    capture_for_adapters, capture_snapshot, default_snapshot_path, diff_snapshots,
    initial_snapshot_path_for, load_snapshot, restore_dns_snapshot, save_mutation_snapshots,
};
use nettoggle_rs::traits::{
    DnsFamilyConfig, DryRunBackend, EventDebouncer, IcsRole, NetworkBackend, find_adapter,
    format_status_table,
};
use tracing_subscriber::EnvFilter;

/// Command-line interface for NetToggle RS.
#[derive(Clone, Debug, Parser)]
#[command(name = "nettoggle-rs", version, about)]
struct Cli {
    /// Print adapters, DNS servers, gateways, and link state.
    #[arg(long)]
    status: bool,

    /// Emit JSON output for `--status`.
    #[arg(long)]
    json: bool,

    /// Include software loopback adapters in `--status`.
    #[arg(long)]
    all: bool,

    /// Launch the native Windows system tray utility (hidden until tray icon is clicked).
    #[arg(long)]
    tray: bool,

    /// Start minimized in the system tray without opening the dashboard window.
    #[arg(long)]
    minimized: bool,

    /// Subscribe to live IP Helper interface and address change notifications.
    #[arg(long)]
    watch: bool,

    /// Debounce window (milliseconds) for `--watch` event coalescing (overrides config).
    #[arg(long)]
    debounce_ms: Option<u64>,

    /// Path to `config.toml` (defaults to `%APPDATA%\NetToggle\config.toml`).
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Path to the snapshot JSON file (defaults to config override or `%APPDATA%\NetToggle\snapshots\last.json`).
    #[arg(long, value_name = "PATH")]
    snapshot_path: Option<PathBuf>,

    /// Log intended mutations without modifying Windows network state or writing snapshots.
    #[arg(long)]
    dry_run: bool,

    /// Apply a DNS profile to an adapter: `--apply-dns <ADAPTER> <PROFILE>`.
    #[arg(long, num_args = 2, value_names = ["ADAPTER", "PROFILE"])]
    apply_dns: Option<Vec<String>>,

    /// Restore DNS settings from the last saved snapshot (or the specified path).
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "PATH")]
    restore_snapshot: Option<String>,

    /// Restore DNS settings from the immutable initial backup snapshot (`initial.json`).
    #[arg(long)]
    restore_initial: bool,

    /// Test UDP/53 DNS query latency for one profile key, or all static profiles if omitted.
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "PROFILE")]
    test_dns: Option<String>,

    /// Enable ICS sharing: `--ics-enable <PUBLIC_ADAPTER> <PRIVATE_ADAPTER>`.
    #[arg(long, num_args = 2, value_names = ["PUBLIC_ADAPTER", "PRIVATE_ADAPTER"])]
    ics_enable: Option<Vec<String>>,

    /// Disable Internet Connection Sharing on all adapters.
    #[arg(long)]
    ics_disable: bool,

    /// Restart (disable -> wait -> re-enable) a single network adapter without wiping profiles.
    #[arg(long, alias = "restart-adapter", value_name = "ADAPTER")]
    reset_adapter: Option<String>,

    /// Confirm resetting an adapter that carries the active default route.
    #[arg(long)]
    confirm_active_uplink: bool,

    /// Flush the Windows DNS resolver cache.
    #[arg(long)]
    flush_dns: bool,

    /// Check GitHub Releases for a newer version of NetToggle RS.
    #[arg(long)]
    check_update: bool,

    /// Internal flag passed during self-update relaunch so the new process waits for exit.
    #[arg(long, hide = true)]
    post_update: bool,

    /// Log level filter (`error`, `warn`, `info`, `debug`, `trace`; overrides config).
    #[arg(long)]
    log_level: Option<String>,
}

fn main() -> Result<()> {
    nettoggle_rs::updater::cleanup_old_binary();

    // Attach to caller's console only when invoked with CLI flags so double-clicking
    // the app shows zero console window.
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let wants_console = raw_args.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "--status"
                | "--json"
                | "--watch"
                | "--dry-run"
                | "--test-dns"
                | "--check-update"
                | "--help"
                | "-h"
                | "--version"
                | "-V"
        )
    });
    if wants_console {
        nettoggle_rs::system::attach_parent_console();
    }

    let cli = Cli::parse();
    let config = load_config(&cli)?;
    let log_level = cli
        .log_level
        .as_deref()
        .unwrap_or(&config.general.log_level);
    init_tracing(log_level);

    if cli.watch {
        let debounce_ms = cli.debounce_ms.unwrap_or(config.general.debounce_ms);
        return run_watch(Duration::from_millis(debounce_ms));
    }

    if cli.check_update {
        let current = env!("CARGO_PKG_VERSION");
        match nettoggle_rs::updater::check_for_update(current) {
            Ok(nettoggle_rs::updater::UpdateCheckResult::UpToDate { current, latest }) => {
                println!("NetToggle RS is up to date (current v{current}, latest v{latest}).");
            }
            Ok(nettoggle_rs::updater::UpdateCheckResult::Available(info)) => {
                println!(
                    "Update available: v{} (current v{current}) — {}",
                    info.version, info.html_url
                );
            }
            Err(err) => anyhow::bail!("update check failed: {err}"),
        }
        return Ok(());
    }

    let snapshot_path = resolve_snapshot_path(&cli, &config)?;
    let has_explicit_cli_action = cli.status
        || cli.apply_dns.is_some()
        || cli.restore_snapshot.is_some()
        || cli.restore_initial
        || cli.test_dns.is_some()
        || cli.ics_enable.is_some()
        || cli.ics_disable
        || cli.reset_adapter.is_some()
        || cli.flush_dns;

    #[cfg(feature = "tray")]
    if cli.tray || !has_explicit_cli_action {
        let mut instance = nettoggle_rs::system::SingleInstanceGuard::acquire();
        if instance.already_running && cli.post_update {
            // Wait up to ~5s for the previous binary to exit after launching this update.
            for _ in 0..25 {
                std::thread::sleep(Duration::from_millis(200));
                drop(instance);
                instance = nettoggle_rs::system::SingleInstanceGuard::acquire();
                if !instance.already_running {
                    break;
                }
            }
        }
        if instance.already_running {
            let _ = nettoggle_rs::system::signal_existing_instance();
            return Ok(());
        }
        let show_dashboard = !cli.minimized;
        return nettoggle_rs::tray::run_tray(config, snapshot_path, show_dashboard);
    }
    #[cfg(not(feature = "tray"))]
    if cli.tray {
        anyhow::bail!("This binary was built without the `tray` feature.");
    }
    let _ = has_explicit_cli_action;

    // Enforce snapshot directory confinement when invoked elevated outside --dry-run.
    if nettoggle_rs::system::is_process_elevated()
        && !cli.dry_run
        && let Ok(default_dir) = default_snapshots_dir()
    {
        if let Some(ref explicit_snap) = cli.snapshot_path {
            let _ = validate_confined_snapshot_path(explicit_snap, &default_dir)?;
        }
        if let Some(ref explicit_restore) = cli.restore_snapshot
            && !explicit_restore.is_empty()
        {
            let _ = validate_confined_snapshot_path(
                std::path::Path::new(explicit_restore),
                &default_dir,
            )?;
        }
    }

    let win32 = Win32NetworkBackend::new();

    if cli.dry_run {
        let adapters = win32
            .list_adapters()
            .context("failed to read adapter snapshot for --dry-run")?;
        let ics_state = match win32.get_ics_state() {
            Ok(state) => state,
            Err(err) => {
                tracing::debug!(error = %err, "ICS state unavailable for --dry-run snapshot");
                Default::default()
            }
        };
        let dry_run = DryRunBackend::from_snapshot(adapters, ics_state);
        let output = execute_cli(&cli, &config, &dry_run, &snapshot_path, true)?;
        if let Some(text) = output {
            println!("{text}");
        }
        return Ok(());
    }

    let output = execute_cli(&cli, &config, &win32, &snapshot_path, false)?;
    if let Some(text) = output {
        println!("{text}");
    }
    Ok(())
}

fn load_config(cli: &Cli) -> Result<AppConfig> {
    if let Some(path) = &cli.config {
        AppConfig::load_from_path(path)
            .with_context(|| format!("failed to load config file `{}`", path.display()))
    } else {
        match default_config_path() {
            Ok(path) => AppConfig::load_or_default(&path)
                .with_context(|| format!("failed to load default config `{}`", path.display())),
            Err(_) => Ok(AppConfig::default()),
        }
    }
}

fn resolve_snapshot_path(cli: &Cli, config: &AppConfig) -> Result<PathBuf> {
    if let Some(path) = &cli.snapshot_path {
        return Ok(path.clone());
    }
    if let Some(path) = config.snapshot_path_override() {
        return Ok(path);
    }
    default_snapshot_path().context("failed to resolve default snapshot path")
}

fn default_snapshots_dir() -> Result<PathBuf> {
    let default_file =
        default_snapshot_path().context("failed to resolve default snapshot path")?;
    default_file
        .parent()
        .map(std::path::Path::to_path_buf)
        .context("default snapshot path has no parent directory")
}

/// Ensures `candidate` resides strictly inside `snapshots_dir` without `..` traversal.
fn validate_confined_snapshot_path(
    candidate: &std::path::Path,
    snapshots_dir: &std::path::Path,
) -> Result<PathBuf> {
    use std::path::Component;
    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            anyhow::bail!(
                "refusing snapshot path `{}` containing parent traversal (`..`)",
                candidate.display()
            );
        }
    }
    let base = if snapshots_dir.exists() {
        std::fs::canonicalize(snapshots_dir).unwrap_or_else(|_| snapshots_dir.to_path_buf())
    } else {
        snapshots_dir.to_path_buf()
    };
    let resolved = if candidate.exists() {
        std::fs::canonicalize(candidate).with_context(|| {
            format!(
                "failed to canonicalize snapshot path `{}`",
                candidate.display()
            )
        })?
    } else {
        let parent = candidate
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "snapshot path `{}` must live inside `{}`",
                    candidate.display(),
                    snapshots_dir.display()
                )
            })?;
        let canon_parent = if parent.exists() {
            std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf())
        } else {
            parent.to_path_buf()
        };
        let file_name = candidate
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("snapshot path has no filename"))?;
        canon_parent.join(file_name)
    };
    if !resolved.starts_with(&base) {
        anyhow::bail!(
            "refusing snapshot path `{}` outside `{}`",
            candidate.display(),
            snapshots_dir.display()
        );
    }
    Ok(resolved)
}

fn init_tracing(level: &str) {
    let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

/// Executes parsed CLI actions against any [`NetworkBackend`].
///
/// Kept pure with respect to OS networking so unit tests can exercise every flag
/// against [`DryRunBackend`].
fn execute_cli(
    cli: &Cli,
    config: &AppConfig,
    backend: &dyn NetworkBackend,
    snapshot_path: &std::path::Path,
    is_dry_run: bool,
) -> Result<Option<String>> {
    let mut executed_any = false;
    let mut status_output = None;

    if cli.status {
        executed_any = true;
        status_output = Some(render_status(backend, cli.json, cli.all)?);
    }

    if let Some(args) = &cli.apply_dns {
        executed_any = true;
        let (adapter_sel, profile_name) = pair_args(args, "apply-dns")?;
        let adapters = backend.list_adapters()?;
        let adapter = find_adapter(&adapters, adapter_sel)?;
        let profile = config
            .get_profile(profile_name)
            .with_context(|| format!("failed to resolve DNS profile `{profile_name}`"))?;

        let snap = capture_for_adapters(
            backend,
            std::slice::from_ref(adapter),
            format!("apply-dns:{}", profile.name),
        )?;
        if is_dry_run {
            tracing::info!(
                snapshot_path = %snapshot_path.display(),
                adapter = %adapter.friendly_name,
                profile = %profile.name,
                "dry-run: would ensure immutable initial backup and save pre-change snapshot before applying DNS"
            );
        } else {
            let created_initial =
                save_mutation_snapshots(snapshot_path, &snap).with_context(|| {
                    format!("failed to save snapshot to `{}`", snapshot_path.display())
                })?;
            tracing::info!(
                snapshot_path = %snapshot_path.display(),
                created_initial,
                "saved pre-change DNS snapshot"
            );
        }

        backend.apply_dns(&adapter.id, &profile)?;
        backend.flush_dns()?;
    }

    if let Some(explicit_path) = &cli.restore_snapshot {
        executed_any = true;
        let path = if explicit_path.is_empty() {
            snapshot_path.to_path_buf()
        } else {
            PathBuf::from(explicit_path)
        };
        let target_snapshot = load_snapshot(&path)
            .with_context(|| format!("failed to load snapshot `{}`", path.display()))?;
        let current_snapshot = capture_snapshot(backend, "pre-restore-diff")?;
        let diffs = diff_snapshots(&current_snapshot, &target_snapshot);
        tracing::info!(
            snapshot_path = %path.display(),
            changes = diffs.len(),
            diffs = ?diffs,
            "calculated snapshot rollback diff"
        );
        let restored = restore_dns_snapshot(backend, &target_snapshot)?;
        tracing::info!(
            restored_adapters = restored,
            "snapshot DNS restore completed"
        );
    }

    if cli.restore_initial {
        executed_any = true;
        let path = initial_snapshot_path_for(snapshot_path);
        let target_snapshot = load_snapshot(&path)
            .with_context(|| format!("failed to load initial backup `{}`", path.display()))?;
        let restored = restore_dns_snapshot(backend, &target_snapshot)?;
        tracing::info!(
            initial_snapshot = %path.display(),
            restored_adapters = restored,
            "initial backup restore completed"
        );
    }

    if let Some(target_profile) = &cli.test_dns {
        executed_any = true;
        let mut lines = Vec::new();
        let keys: Vec<String> = if target_profile.trim().is_empty() {
            config.profiles.keys().cloned().collect()
        } else {
            vec![target_profile.trim().to_ascii_lowercase()]
        };
        for key in keys {
            let profile = config
                .get_profile(&key)
                .with_context(|| format!("failed to resolve DNS profile `{key}`"))?;
            let result = test_profile_latency(&profile.config, DEFAULT_DNS_PING_TIMEOUT);
            lines.push(format!("{key}: {}", result.detail));
        }
        status_output = Some(lines.join("\n"));
    }

    if let Some(args) = &cli.ics_enable {
        executed_any = true;
        let (pub_sel, priv_sel) = pair_args(args, "ics-enable")?;
        let adapters = backend.list_adapters()?;
        let public = find_adapter(&adapters, pub_sel)?;
        let private = find_adapter(&adapters, priv_sel)?;
        if is_dry_run {
            tracing::info!(
                snapshot_path = %snapshot_path.display(),
                public_adapter = %public.friendly_name,
                private_adapter = %private.friendly_name,
                "dry-run: would ensure initial backup and save snapshot before enabling ICS"
            );
        } else {
            let snap = capture_snapshot(backend, "ics-enable")?;
            let _ = save_mutation_snapshots(snapshot_path, &snap).with_context(|| {
                format!("failed to save snapshot to `{}`", snapshot_path.display())
            })?;
        }
        backend.enable_ics(&public.id, &private.id)?;
    }

    if cli.ics_disable {
        executed_any = true;
        if is_dry_run {
            tracing::info!(
                snapshot_path = %snapshot_path.display(),
                "dry-run: would ensure initial backup and save snapshot before disabling ICS"
            );
        } else {
            let snap = capture_snapshot(backend, "ics-disable")?;
            let _ = save_mutation_snapshots(snapshot_path, &snap).with_context(|| {
                format!("failed to save snapshot to `{}`", snapshot_path.display())
            })?;
        }
        backend.disable_ics()?;
    }

    if let Some(selector) = &cli.reset_adapter {
        executed_any = true;
        let adapters = backend.list_adapters()?;
        let adapter = find_adapter(&adapters, selector)?;
        if adapter.has_default_route
            && config.general.confirm_active_uplink_reset
            && !cli.confirm_active_uplink
            && !is_dry_run
        {
            anyhow::bail!(
                "Adapter `{}` ({}) carries the active default route. Re-run with `--confirm-active-uplink` (or `--dry-run`) to proceed.",
                adapter.friendly_name,
                adapter.id
            );
        }
        let timeout = match config.general.reset_revert_timeout_secs {
            0 => None,
            secs => Some(secs),
        };
        backend.reset_adapter(&adapter.id, config.general.restart_wait_ms, timeout)?;
    }

    if cli.flush_dns {
        executed_any = true;
        backend.flush_dns()?;
    }

    if !executed_any {
        status_output = Some(render_status(backend, cli.json, cli.all)?);
    }

    Ok(status_output)
}

fn render_status(
    backend: &dyn NetworkBackend,
    as_json: bool,
    include_loopback: bool,
) -> Result<String> {
    let adapters = backend.list_adapters()?;
    if as_json {
        let filtered: Vec<_> = adapters
            .into_iter()
            .filter(|adapter| include_loopback || !adapter.is_loopback())
            .collect();
        return serde_json::to_string_pretty(&filtered).context("failed to serialize status JSON");
    }

    let mut out = format_status_table(&adapters, include_loopback);
    for adapter in adapters
        .iter()
        .filter(|adapter| include_loopback || !adapter.is_loopback())
    {
        match backend.get_adapter_dns_config(&adapter.id) {
            Ok(cfg) => {
                out.push_str(&format!(
                    "  DNS Mode [{}]: IPv4={} | IPv6={}\n",
                    adapter.friendly_name,
                    format_family_mode(&cfg.ipv4),
                    format_family_mode(&cfg.ipv6),
                ));
            }
            Err(err) => {
                tracing::debug!(
                    adapter = %adapter.friendly_name,
                    error = %err,
                    "per-family DNS config unavailable for status display"
                );
            }
        }
    }

    match backend.get_ics_state() {
        Ok(ics) => {
            let pub_name = ics
                .public_adapter()
                .map(|e| format!("{} ({})", e.friendly_name, e.adapter_id.guid))
                .unwrap_or_else(|| "None".to_owned());
            let priv_name = ics
                .private_adapter()
                .map(|e| format!("{} ({})", e.friendly_name, e.adapter_id.guid))
                .unwrap_or_else(|| "None".to_owned());
            let shared_count = ics
                .entries
                .iter()
                .filter(|e| e.role != IcsRole::None)
                .count();
            out.push_str(&format!(
                "ICS: {} active | Public={pub_name} | Private={priv_name}\n",
                shared_count
            ));
        }
        Err(err) => {
            out.push_str(&format!("ICS: unavailable ({err})\n"));
        }
    }
    Ok(out)
}

fn format_family_mode<T: ToString>(config: &DnsFamilyConfig<T>) -> String {
    match config {
        DnsFamilyConfig::Dhcp => "DHCP".to_owned(),
        DnsFamilyConfig::Static { servers } => {
            let list = servers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!("Static({list})")
        }
        DnsFamilyConfig::Unavailable => "Unavailable".to_owned(),
    }
}

fn pair_args<'a>(
    args: &'a [String],
    flag: &'static str,
) -> Result<(&'a str, &'a str), nettoggle_rs::traits::BackendError> {
    match args {
        [first, second] => Ok((first.as_str(), second.as_str())),
        _ => Err(nettoggle_rs::traits::BackendError::InvalidInput {
            field: flag,
            detail: "expected exactly two arguments".to_owned(),
        }),
    }
}

fn run_watch(debounce_window: Duration) -> Result<()> {
    let (_monitor, rx) = LinkChangeMonitor::start(DEFAULT_EVENT_CHANNEL_CAPACITY, false)
        .context("failed to start IP Helper link-change listener")?;
    let mut debouncer = EventDebouncer::new(debounce_window);
    tracing::info!(
        debounce_ms = debounce_window.as_millis() as u64,
        "listening for live network interface and IP changes (Ctrl+C to stop)"
    );

    loop {
        let next_event = if let Some(deadline) = debouncer.next_deadline() {
            let wait = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(wait) {
                Ok(event) => Some(event),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => break,
            }
        } else {
            // Blocks with zero CPU usage while idle.
            match rx.recv() {
                Ok(event) => Some(event),
                Err(_) => break,
            }
        };

        let now = Instant::now();
        if let Some(event) = next_event {
            debouncer.push(event, now);
        }
        if let Some(batch) = debouncer.poll_ready(now) {
            tracing::info!(count = batch.len(), events = ?batch, "network change burst coalesced");
        }
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use nettoggle_rs::traits::PlannedAction;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn cli_status_json_parses_against_dry_run_backend() {
        let cli = Cli::try_parse_from(["nettoggle-rs", "--status", "--json", "--dry-run"]).unwrap();
        let backend = DryRunBackend::with_mock_adapters();
        let output = execute_cli(
            &cli,
            &AppConfig::default(),
            &backend,
            std::path::Path::new("unused.json"),
            true,
        )
        .unwrap()
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), 3);
    }

    #[test]
    fn cli_all_mutating_flags_route_through_dry_run() {
        let cli = Cli::try_parse_from([
            "nettoggle-rs",
            "--dry-run",
            "--apply-dns",
            "11111111-2222-3333-4444-555555555551",
            "cloudflare",
            "--ics-enable",
            "11111111-2222-3333-4444-555555555551",
            "11111111-2222-3333-4444-555555555553",
            "--ics-disable",
            "--reset-adapter",
            "11111111-2222-3333-4444-555555555552",
            "--flush-dns",
        ])
        .unwrap();
        let backend = DryRunBackend::with_mock_adapters();
        let _ = execute_cli(
            &cli,
            &AppConfig::default(),
            &backend,
            std::path::Path::new("unused.json"),
            true,
        )
        .unwrap();

        let actions = backend.recorded_actions();
        assert_eq!(actions.len(), 6);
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
                carries_default_route: false,
                ..
            })
        ));
        assert!(matches!(actions.get(5), Some(PlannedAction::FlushDns)));
    }

    #[test]
    fn cli_apply_dns_uses_custom_config_and_restores_snapshot_in_dry_run() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("nettoggle_cli_phase2_{nanos}"));
        let snap_path = dir.join("last.json");

        let config = AppConfig::from_toml_str(
            r#"
[profiles.pihole]
display_name = "Pi-hole"
mode = "static"
ipv4 = ["192.168.1.2"]
ipv6 = []
"#,
        )
        .unwrap();

        // Save a snapshot first, then replay it via `--restore-snapshot` against DryRunBackend.
        let backend = DryRunBackend::with_mock_adapters();
        let snap = capture_snapshot(&backend, "pre-change").unwrap();
        let _ = save_mutation_snapshots(&snap_path, &snap).unwrap();

        let apply_cli = Cli::try_parse_from([
            "nettoggle-rs",
            "--dry-run",
            "--apply-dns",
            "11111111-2222-3333-4444-555555555551",
            "pihole",
        ])
        .unwrap();
        let _ = execute_cli(&apply_cli, &config, &backend, &snap_path, true).unwrap();

        let restore_cli = Cli::try_parse_from([
            "nettoggle-rs",
            "--dry-run",
            "--restore-snapshot",
            snap_path.to_str().unwrap(),
        ])
        .unwrap();
        let _ = execute_cli(&restore_cli, &config, &backend, &snap_path, true).unwrap();

        let actions = backend.recorded_actions();
        assert!(matches!(
            actions.first(),
            Some(PlannedAction::ApplyDns { profile_name, .. }) if profile_name == "pihole"
        ));
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, PlannedAction::ApplyDnsConfig { .. }))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_reset_active_uplink_requires_confirmation_outside_dry_run() {
        let cli = Cli::try_parse_from([
            "nettoggle-rs",
            "--reset-adapter",
            "11111111-2222-3333-4444-555555555551",
        ])
        .unwrap();
        let backend = DryRunBackend::with_mock_adapters();
        let err = execute_cli(
            &cli,
            &AppConfig::default(),
            &backend,
            std::path::Path::new("unused.json"),
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("--confirm-active-uplink"));
        assert!(backend.recorded_actions().is_empty());

        let confirmed_cli = Cli::try_parse_from([
            "nettoggle-rs",
            "--reset-adapter",
            "11111111-2222-3333-4444-555555555551",
            "--confirm-active-uplink",
        ])
        .unwrap();
        let _ = execute_cli(
            &confirmed_cli,
            &AppConfig::default(),
            &backend,
            std::path::Path::new("unused.json"),
            false,
        )
        .unwrap();
        assert_eq!(backend.recorded_actions().len(), 1);
    }

    #[test]
    fn cli_restart_alias_restore_initial_and_test_dns_parse_and_route() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("nettoggle_cli_v02_{nanos}"));
        let snap_path = dir.join("last.json");

        let backend = DryRunBackend::with_mock_adapters();
        let snap = capture_snapshot(&backend, "initial-seed").unwrap();
        let created = save_mutation_snapshots(&snap_path, &snap).unwrap();
        assert!(created);

        let cli = Cli::try_parse_from([
            "nettoggle-rs",
            "--dry-run",
            "--restart-adapter",
            "11111111-2222-3333-4444-555555555552",
            "--restore-initial",
        ])
        .unwrap();
        let _ = execute_cli(&cli, &AppConfig::default(), &backend, &snap_path, true).unwrap();

        let actions = backend.recorded_actions();
        assert!(actions.iter().any(|a| matches!(
            a,
            PlannedAction::ResetAdapter {
                restart_wait_ms: 800,
                ..
            }
        )));
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, PlannedAction::ApplyDnsConfig { .. }))
        );

        let test_all = Cli::try_parse_from(["nettoggle-rs", "--test-dns"]).unwrap();
        assert_eq!(test_all.test_dns.as_deref(), Some(""));
        let test_one = Cli::try_parse_from(["nettoggle-rs", "--test-dns", "cloudflare"]).unwrap();
        assert_eq!(test_one.test_dns.as_deref(), Some("cloudflare"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn confined_snapshot_path_blocks_traversal_and_outside_dirs() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("nettoggle_confine_{nanos}"));
        let snaps = dir.join("snapshots");
        std::fs::create_dir_all(&snaps).unwrap();
        let ok_file = snaps.join("last.json");
        std::fs::write(&ok_file, b"{}").unwrap();
        let outside = dir.join("outside.json");
        std::fs::write(&outside, b"{}").unwrap();

        assert!(validate_confined_snapshot_path(&ok_file, &snaps).is_ok());
        assert!(validate_confined_snapshot_path(&snaps.join("new.json"), &snaps).is_ok());
        assert!(validate_confined_snapshot_path(&outside, &snaps).is_err());
        assert!(
            validate_confined_snapshot_path(&snaps.join("..").join("outside.json"), &snaps)
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
