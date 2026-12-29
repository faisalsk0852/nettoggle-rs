//! Native Windows system tray icon, dynamic context menu, and link-drop notifications.
//!
//! Coordinates the tabbed [`DashboardWindow`] with a hidden `HWND_MESSAGE` window driven
//! by blocking `GetMessageW` for zero idle CPU. All mutations run on worker threads (or
//! via a single-action UAC helper) so the UI thread never blocks.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use muda::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    NIF_GUID, NIF_INFO, NIIF_ERROR, NIIF_INFO, NIIF_WARNING, NIM_MODIFY, NOTIFYICONDATAW,
    NOTIFYICONDATAW_0, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, HWND_MESSAGE,
    IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO, MSG, MessageBoxW, PostMessageW,
    PostQuitMessage, RegisterClassW, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP,
    WM_CLOSE, WM_DESTROY, WNDCLASSW,
};
use windows::core::{GUID, PCWSTR};

use crate::adapters::{DEFAULT_EVENT_CHANNEL_CAPACITY, LinkChangeMonitor, str_to_utf16_nul};
use crate::config::{
    AppConfig, MAX_DEBOUNCE_MS, MAX_RESTART_WAIT_MS, MIN_DEBOUNCE_MS, MIN_RESTART_WAIT_MS,
    default_config_path, normalize_profile_key,
};
use crate::dns_ping::{DEFAULT_DNS_PING_TIMEOUT, test_profile_latency};
use crate::gui::{DashboardState, DashboardWindow, GuiCommand, GuiCommandQueue, WM_GUI_COMMAND};
use crate::ics::Win32NetworkBackend;
use crate::snapshot::{
    capture_for_adapters, capture_snapshot, initial_snapshot_path_for, load_snapshot,
    restore_dns_snapshot, save_mutation_snapshots,
};
use crate::system::{
    TRAY_MESSAGE_WINDOW_CLASS, WM_SHOW_DASHBOARD, create_desktop_shortcut, is_process_elevated,
    open_path_with_shell, relaunch_elevated,
};
use crate::traits::{
    AdapterDnsConfig, AdapterInfo, BackendError, DnsFamilyConfig, EventDebouncer, IcsState,
    NetworkBackend, OperationalStatus, format_link_speed, normalize_guid, select_primary_adapter,
};
use crate::updater::{
    ReleaseInfo, UpdateCheckResult, UpdateUiState, check_for_update, download_and_install_update,
};

/// Stable GUID used to target balloon notifications directly at our tray icon via `NIF_GUID`.
const TRAY_ICON_GUID: u128 = 0x7b2f_94d1_8a63_4e0c_9f52_31c8_6d4e_9012;
/// Maximum quick-pair entries rendered in the ICS submenu.
const MAX_QUICK_ICS_PAIRS: usize = 6;

const WM_REFRESH_STATE: u32 = WM_APP + 1;
const WM_WORKER_DONE: u32 = WM_APP + 2;
const WM_MENU_ACTION: u32 = WM_APP + 3;

/// Decoded action triggered by clicking a system tray menu item.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrayAction {
    /// Open and focus the main Dashboard GUI window.
    OpenDashboard,
    /// Reload `config.toml` from disk and rebuild the tray menu and GUI.
    ReloadConfig,
    /// Switch DNS profile on the adapter identified by `guid`.
    ApplyDns {
        /// Normalized adapter GUID.
        guid: String,
        /// Profile key from `config.toml`.
        profile: String,
    },
    /// Disable and re-enable the adapter identified by `guid`.
    ResetAdapter {
        /// Normalized adapter GUID.
        guid: String,
    },
    /// Enable ICS sharing between `public_guid` and `private_guid`.
    EnableIcs {
        /// Public uplink adapter GUID.
        public_guid: String,
        /// Private downstream adapter GUID.
        private_guid: String,
    },
    /// Disable ICS sharing on all adapters.
    DisableIcs,
    /// Flush Windows DNS resolver cache.
    FlushDns,
    /// Restore DNS settings from the last saved snapshot.
    RestoreSnapshot,
    /// Restore DNS settings from the immutable initial backup snapshot.
    RestoreInitialSnapshot,
    /// Open `config.toml` in the user's default editor.
    OpenConfig,
    /// Open the log directory in Explorer/default viewer.
    ViewLogs,
    /// Check GitHub Releases for a newer version.
    CheckForUpdates,
    /// Exit the tray utility cleanly.
    Quit,
}

/// Detected operational link transition between two adapter snapshots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinkTransition {
    /// Friendly name for user-facing notifications.
    pub friendly_name: String,
    /// Normalized stable adapter GUID.
    pub guid: String,
    /// `true` when the link recovered to `Up`; `false` when it dropped.
    pub became_up: bool,
    /// Previous operational status.
    pub previous: OperationalStatus,
    /// New operational status.
    pub current: OperationalStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BalloonLevel {
    Info,
    Warning,
    Error,
}

#[derive(Debug)]
struct WorkerResult {
    title: String,
    message: String,
    level: BalloonLevel,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct LatencyUpdate {
    key: String,
    latency_ms: Option<u32>,
    tested_unix: u64,
}

#[derive(Debug)]
enum UpdateEvent {
    Checked(Result<UpdateCheckResult, String>),
    Installed {
        release: ReleaseInfo,
        result: Result<String, String>,
    },
}

#[derive(Clone, Copy, Debug)]
struct NotifyHwnd(isize);

impl NotifyHwnd {
    fn as_hwnd(self) -> HWND {
        HWND(self.0 as *mut std::ffi::c_void)
    }

    fn post(self, msg: u32) {
        // SAFETY: `PostMessageW` is documented as thread-safe; ignoring errors handles shutdown races.
        let _ = unsafe { PostMessageW(Some(self.as_hwnd()), msg, WPARAM(0), LPARAM(0)) };
    }
}

struct SharedQueues {
    menu_ids: Mutex<VecDeque<String>>,
    worker_results: Mutex<VecDeque<WorkerResult>>,
    latency_updates: Mutex<VecDeque<Vec<LatencyUpdate>>>,
    update_events: Mutex<VecDeque<UpdateEvent>>,
}

impl SharedQueues {
    fn new() -> Self {
        Self {
            menu_ids: Mutex::new(VecDeque::new()),
            worker_results: Mutex::new(VecDeque::new()),
            latency_updates: Mutex::new(VecDeque::new()),
            update_events: Mutex::new(VecDeque::new()),
        }
    }

    fn push_menu_id(&self, id: String) {
        let mut q = self.menu_ids.lock().unwrap_or_else(PoisonError::into_inner);
        q.push_back(id);
    }

    fn drain_menu_ids(&self) -> Vec<String> {
        let mut q = self.menu_ids.lock().unwrap_or_else(PoisonError::into_inner);
        q.drain(..).collect()
    }

    fn push_worker_result(&self, result: WorkerResult) {
        let mut q = self
            .worker_results
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        q.push_back(result);
    }

    fn drain_worker_results(&self) -> Vec<WorkerResult> {
        let mut q = self
            .worker_results
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        q.drain(..).collect()
    }

    fn push_latency_updates(&self, updates: Vec<LatencyUpdate>) {
        let mut q = self
            .latency_updates
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        q.push_back(updates);
    }

    fn drain_latency_updates(&self) -> Vec<Vec<LatencyUpdate>> {
        let mut q = self
            .latency_updates
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        q.drain(..).collect()
    }

    fn push_update_event(&self, event: UpdateEvent) {
        let mut q = self
            .update_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        q.push_back(event);
    }

    fn drain_update_events(&self) -> Vec<UpdateEvent> {
        let mut q = self
            .update_events
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        q.drain(..).collect()
    }
}

struct TrayRuntime {
    config: AppConfig,
    config_path: PathBuf,
    snapshot_path: PathBuf,
    log_dir: PathBuf,
    backend: Arc<Win32NetworkBackend>,
    tray_icon: TrayIcon,
    dashboard: DashboardWindow,
    hwnd: NotifyHwnd,
    queues: Arc<SharedQueues>,
    gui_commands: Arc<GuiCommandQueue>,
    last_adapters: Vec<AdapterInfo>,
}

thread_local! {
    static LOCAL_RUNTIME: RefCell<Option<Box<TrayRuntime>>> = const { RefCell::new(None) };
}

/// Encodes a [`TrayAction`] into a deterministic `muda::MenuId` string.
pub fn encode_action_id(action: &TrayAction) -> String {
    match action {
        TrayAction::OpenDashboard => "open_dashboard".to_owned(),
        TrayAction::ReloadConfig => "reload_config".to_owned(),
        TrayAction::ApplyDns { guid, profile } => format!("dns|{guid}|{profile}"),
        TrayAction::ResetAdapter { guid } => format!("reset|{guid}"),
        TrayAction::EnableIcs {
            public_guid,
            private_guid,
        } => format!("ics|{public_guid}|{private_guid}"),
        TrayAction::DisableIcs => "ics_disable".to_owned(),
        TrayAction::FlushDns => "flush_dns".to_owned(),
        TrayAction::RestoreSnapshot => "restore_snapshot".to_owned(),
        TrayAction::RestoreInitialSnapshot => "restore_initial".to_owned(),
        TrayAction::OpenConfig => "open_config".to_owned(),
        TrayAction::ViewLogs => "view_logs".to_owned(),
        TrayAction::CheckForUpdates => "check_updates".to_owned(),
        TrayAction::Quit => "quit".to_owned(),
    }
}

/// Decodes a `muda::MenuId` string back into a [`TrayAction`].
pub fn decode_action_id(id: &str) -> Option<TrayAction> {
    let mut parts = id.split('|');
    match parts.next()? {
        "open_dashboard" => Some(TrayAction::OpenDashboard),
        "reload_config" => Some(TrayAction::ReloadConfig),
        "dns" => Some(TrayAction::ApplyDns {
            guid: parts.next()?.to_owned(),
            profile: parts.next()?.to_owned(),
        }),
        "reset" => Some(TrayAction::ResetAdapter {
            guid: parts.next()?.to_owned(),
        }),
        "ics" => Some(TrayAction::EnableIcs {
            public_guid: parts.next()?.to_owned(),
            private_guid: parts.next()?.to_owned(),
        }),
        "ics_disable" => Some(TrayAction::DisableIcs),
        "flush_dns" => Some(TrayAction::FlushDns),
        "restore_snapshot" => Some(TrayAction::RestoreSnapshot),
        "restore_initial" => Some(TrayAction::RestoreInitialSnapshot),
        "open_config" => Some(TrayAction::OpenConfig),
        "view_logs" => Some(TrayAction::ViewLogs),
        "check_updates" => Some(TrayAction::CheckForUpdates),
        "quit" => Some(TrayAction::Quit),
        _ => None,
    }
}

/// Renders a 32×32 RGBA circular status icon (green=Up, amber=ICS active, red=Down, slate=none).
pub fn render_status_icon(has_adapters: bool, primary_up: bool, ics_active: bool) -> Vec<u8> {
    const SIZE: u32 = 32;
    let (r, g, b): (u8, u8, u8) = if !has_adapters {
        (100, 116, 139) // slate
    } else if ics_active && primary_up {
        (245, 158, 11) // amber
    } else if primary_up {
        (34, 197, 94) // emerald
    } else {
        (239, 68, 68) // red
    };

    let mut rgba = Vec::with_capacity((SIZE * SIZE * 4) as usize);
    let center = 15.5_f32;
    for y in 0..SIZE {
        for x in 0..SIZE {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let dist = (dx * dx + dy * dy).sqrt();
            if dist <= 11.0 {
                rgba.extend_from_slice(&[r, g, b, 255]);
            } else if dist <= 13.5 {
                rgba.extend_from_slice(&[248, 250, 252, 240]);
            } else if dist <= 14.5 {
                rgba.extend_from_slice(&[15, 23, 42, 140]);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    rgba
}

/// Detects link-drop and link-recovery transitions strictly by normalized adapter GUID.
pub fn detect_link_transitions(
    previous: &[AdapterInfo],
    current: &[AdapterInfo],
) -> Vec<LinkTransition> {
    let mut transitions = Vec::new();
    for curr in current {
        if curr.is_loopback() {
            continue;
        }
        let Some(prev) = previous.iter().find(|p| p.id.guid == curr.id.guid) else {
            continue;
        };
        let was_up = prev.status.is_up();
        let is_up = curr.status.is_up();
        if was_up != is_up {
            transitions.push(LinkTransition {
                friendly_name: curr.friendly_name.clone(),
                guid: curr.id.guid.clone(),
                became_up: is_up,
                previous: prev.status,
                current: curr.status,
            });
        }
    }
    transitions
}

/// Returns the default log directory (`%APPDATA%\NetToggle\logs`).
pub fn default_log_dir() -> Result<PathBuf> {
    let appdata = std::env::var_os("APPDATA").context("APPDATA environment variable is not set")?;
    Ok(PathBuf::from(appdata).join("NetToggle").join("logs"))
}

/// Runs the native Windows GUI dashboard and system tray loop until the user selects **Quit**.
pub fn run_tray(config: AppConfig, snapshot_path: PathBuf, show_dashboard: bool) -> Result<()> {
    let config_path = default_config_path().unwrap_or_else(|_| PathBuf::from("config.toml"));
    let log_dir = default_log_dir().unwrap_or_else(|_| PathBuf::from("."));
    let _ = fs::create_dir_all(&log_dir);

    let hwnd = create_message_window()?;
    let queues = Arc::new(SharedQueues::new());
    let gui_commands = Arc::new(GuiCommandQueue::new());
    let backend = Arc::new(Win32NetworkBackend::new());

    let initial_adapters = backend.list_adapters().unwrap_or_default();
    let initial_dns = fetch_dns_configs(backend.as_ref(), &initial_adapters);
    let initial_ics = backend.get_ics_state().unwrap_or_default();
    let last_snapshot = load_snapshot(&snapshot_path).ok();
    let initial_snapshot = load_snapshot(&initial_snapshot_path_for(&snapshot_path)).ok();

    let (icon, tooltip, menu) =
        build_tray_visuals(&config, &initial_adapters, &initial_dns, &initial_ics)?;

    let tray_icon = TrayIconBuilder::new()
        .with_guid(TRAY_ICON_GUID)
        .with_tooltip(tooltip)
        .with_icon(icon)
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()
        .context("failed to create Windows system tray icon")?;

    let dashboard =
        DashboardWindow::create(hwnd.as_hwnd(), Arc::clone(&gui_commands), show_dashboard)?;
    dashboard.update_state(&DashboardState {
        config: &config,
        adapters: &initial_adapters,
        dns_configs: &initial_dns,
        ics: &initial_ics,
        config_path: &config_path,
        snapshot_path: &snapshot_path,
        last_snapshot: last_snapshot.as_ref(),
        initial_snapshot: initial_snapshot.as_ref(),
    });

    // Left-click or double-click on the tray icon opens/focuses the Dashboard GUI.
    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
        if matches!(
            event,
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            }
        ) {
            hwnd.post(WM_SHOW_DASHBOARD);
        }
    }));

    let menu_queues = Arc::clone(&queues);
    MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
        menu_queues.push_menu_id(event.id.0);
        hwnd.post(WM_MENU_ACTION);
    })));

    let debounce_window = Duration::from_millis(config.general.debounce_ms);
    let _watcher = spawn_link_watcher(hwnd, debounce_window)?;

    let runtime = Box::new(TrayRuntime {
        config,
        config_path,
        snapshot_path,
        log_dir,
        backend,
        tray_icon,
        dashboard,
        hwnd,
        queues,
        gui_commands,
        last_adapters: initial_adapters,
    });
    LOCAL_RUNTIME.with(|slot| {
        *slot.borrow_mut() = Some(runtime);
    });

    tracing::info!(
        elevated = is_process_elevated(),
        show_dashboard,
        "NetToggle RS GUI and system tray started"
    );

    // Event-driven Win32 message loop: zero CPU usage when idle.
    let mut msg = MSG::default();
    loop {
        // SAFETY: `msg` is a valid stack buffer passed to `GetMessageW`.
        let status = unsafe { GetMessageW(&mut msg, None, 0, 0) };
        if status.0 <= 0 {
            break;
        }
        // SAFETY: Dispatches the message retrieved by `GetMessageW` on this thread.
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    MenuEvent::set_event_handler(None);
    LOCAL_RUNTIME.with(|slot| {
        if let Some(rt) = slot.borrow_mut().take() {
            rt.dashboard.destroy();
            drop(rt);
        }
    });
    // SAFETY: `hwnd` was created on this thread via `CreateWindowExW`.
    let _ = unsafe { DestroyWindow(hwnd.as_hwnd()) };
    Ok(())
}

fn fetch_dns_configs(
    backend: &dyn NetworkBackend,
    adapters: &[AdapterInfo],
) -> Vec<(String, AdapterDnsConfig)> {
    adapters
        .iter()
        .filter(|a| !a.is_loopback())
        .filter_map(|a| {
            backend
                .get_adapter_dns_config(&a.id)
                .ok()
                .map(|cfg| (a.id.guid.clone(), cfg))
        })
        .collect()
}

fn spawn_link_watcher(
    hwnd: NotifyHwnd,
    debounce_window: Duration,
) -> Result<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("nettoggle-link-watcher".to_owned())
        .spawn(move || {
            let (_monitor, rx) =
                match LinkChangeMonitor::start(DEFAULT_EVENT_CHANNEL_CAPACITY, false) {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::error!(error = %err, "failed to start tray link-change watcher");
                        return;
                    }
                };
            let mut debouncer = EventDebouncer::new(debounce_window);
            loop {
                let event = if let Some(deadline) = debouncer.next_deadline() {
                    let wait = deadline.saturating_duration_since(Instant::now());
                    match rx.recv_timeout(wait) {
                        Ok(ev) => Some(ev),
                        Err(RecvTimeoutError::Timeout) => None,
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                } else {
                    match rx.recv() {
                        Ok(ev) => Some(ev),
                        Err(_) => break,
                    }
                };

                let now = Instant::now();
                if let Some(ev) = event {
                    debouncer.push(ev, now);
                }
                if let Some(batch) = debouncer.poll_ready(now) {
                    tracing::debug!(
                        count = batch.len(),
                        "debounced network change burst; refreshing GUI and tray"
                    );
                    hwnd.post(WM_REFRESH_STATE);
                }
            }
        })
        .context("failed to spawn link watcher thread")
}

fn create_message_window() -> Result<NotifyHwnd> {
    let class_name = str_to_utf16_nul(TRAY_MESSAGE_WINDOW_CLASS, "window_class")
        .context("invalid window class name")?;
    // SAFETY: Passing `None` returns the current module instance handle.
    let hinstance = unsafe { GetModuleHandleW(None) }.context("GetModuleHandleW failed")?;

    let wnd_class = WNDCLASSW {
        lpfnWndProc: Some(message_wnd_proc),
        hInstance: hinstance.into(),
        lpszClassName: PCWSTR::from_raw(class_name.as_ptr()),
        ..WNDCLASSW::default()
    };
    // SAFETY: `class_name` is NUL-terminated and lives for the duration of `RegisterClassW`.
    unsafe { RegisterClassW(&wnd_class) };

    // SAFETY: Creates a message-only window (`HWND_MESSAGE`) owned by this thread.
    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            PCWSTR::from_raw(class_name.as_ptr()),
            PCWSTR::from_raw(class_name.as_ptr()),
            WINDOW_STYLE::default(),
            0,
            0,
            0,
            0,
            Some(HWND_MESSAGE),
            None,
            Some(hinstance.into()),
            None,
        )
    }
    .context("CreateWindowExW failed for hidden tray message window")?;

    Ok(NotifyHwnd(hwnd.0 as isize))
}

unsafe extern "system" fn message_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_SHOW_DASHBOARD => {
            LOCAL_RUNTIME.with(|slot| {
                if let Some(rt) = slot.borrow_mut().as_mut() {
                    refresh_all(rt, false);
                    rt.dashboard.show_and_focus();
                }
            });
            LRESULT(0)
        }
        WM_REFRESH_STATE => {
            LOCAL_RUNTIME.with(|slot| {
                if let Some(rt) = slot.borrow_mut().as_mut() {
                    refresh_all(rt, true);
                }
            });
            LRESULT(0)
        }
        WM_WORKER_DONE => {
            let mut should_quit = false;
            LOCAL_RUNTIME.with(|slot| {
                if let Some(rt) = slot.borrow_mut().as_mut() {
                    let mut should_refresh = false;
                    for event in rt.queues.drain_update_events() {
                        match event {
                            UpdateEvent::Checked(Ok(UpdateCheckResult::UpToDate {
                                current,
                                latest,
                            })) => {
                                let msg = format!(
                                    "NetToggle RS is up to date (v{current}, latest v{latest})."
                                );
                                rt.dashboard
                                    .set_update_state(UpdateUiState::UpToDate { latest });
                                rt.dashboard.set_feedback(&msg);
                                show_balloon(
                                    rt.hwnd,
                                    "No Updates Available",
                                    &msg,
                                    BalloonLevel::Info,
                                );
                                append_tray_log(&rt.log_dir, "INFO", &msg);
                            }
                            UpdateEvent::Checked(Ok(UpdateCheckResult::Available(info))) => {
                                let msg = format!(
                                    "Update available: v{} — click Update Now to install.",
                                    info.version
                                );
                                rt.dashboard
                                    .set_update_state(UpdateUiState::Available(info));
                                rt.dashboard.set_feedback(&msg);
                                show_balloon(rt.hwnd, "Update Available", &msg, BalloonLevel::Info);
                                append_tray_log(&rt.log_dir, "INFO", &msg);
                            }
                            UpdateEvent::Checked(Err(err)) => {
                                let msg = format!("Could not check for updates: {err}");
                                rt.dashboard.set_update_state(UpdateUiState::Failed(err));
                                rt.dashboard.set_feedback(&msg);
                                show_balloon(
                                    rt.hwnd,
                                    "Update Check Failed",
                                    &msg,
                                    BalloonLevel::Warning,
                                );
                                append_tray_log(&rt.log_dir, "WARN", &msg);
                            }
                            UpdateEvent::Installed {
                                result: Ok(msg), ..
                            } => {
                                rt.dashboard.set_feedback(&msg);
                                show_balloon(rt.hwnd, "Update Installed", &msg, BalloonLevel::Info);
                                append_tray_log(&rt.log_dir, "INFO", &msg);
                                should_quit = true;
                            }
                            UpdateEvent::Installed {
                                release,
                                result: Err(err),
                            } => {
                                let msg = format!("Update failed: {err}");
                                // Keep Update Available active so the user can retry.
                                rt.dashboard
                                    .set_update_state(UpdateUiState::Available(release));
                                rt.dashboard.set_feedback(&msg);
                                show_balloon(rt.hwnd, "Update Failed", &msg, BalloonLevel::Error);
                                append_tray_log(&rt.log_dir, "ERROR", &msg);
                            }
                        }
                    }
                    for batch in rt.queues.drain_latency_updates() {
                        let summary = apply_latency_updates(&mut rt.config, &batch);
                        let (level, message) = if summary.is_empty() {
                            (
                                BalloonLevel::Info,
                                "No matching static DNS profiles to update.".to_owned(),
                            )
                        } else {
                            match rt.config.save_atomic(&rt.config_path) {
                                Ok(()) => (
                                    BalloonLevel::Info,
                                    format!("DNS ping complete — {}", summary.join(", ")),
                                ),
                                Err(err) => (
                                    BalloonLevel::Warning,
                                    format!(
                                        "DNS ping complete ({}), failed to save: {err}",
                                        summary.join(", ")
                                    ),
                                ),
                            }
                        };
                        append_tray_log(&rt.log_dir, "INFO", &message);
                        rt.dashboard.set_feedback(&message);
                        show_balloon(rt.hwnd, "DNS Latency Test", &message, level);
                        should_refresh = true;
                    }
                    for res in rt.queues.drain_worker_results() {
                        rt.dashboard.set_feedback(&res.message);
                        show_balloon(rt.hwnd, &res.title, &res.message, res.level);
                        should_refresh = true;
                    }
                    if should_refresh {
                        refresh_all(rt, false);
                    }
                }
            });
            if should_quit {
                // SAFETY: Exits current instance so the newly relaunched updated binary takes over.
                unsafe { PostQuitMessage(0) };
            }
            LRESULT(0)
        }
        WM_GUI_COMMAND => {
            LOCAL_RUNTIME.with(|slot| {
                if let Some(rt) = slot.borrow_mut().as_mut() {
                    for cmd in rt.gui_commands.drain() {
                        handle_gui_command(rt, cmd);
                    }
                }
            });
            LRESULT(0)
        }
        WM_MENU_ACTION => {
            let mut should_quit = false;
            LOCAL_RUNTIME.with(|slot| {
                if let Some(rt) = slot.borrow_mut().as_mut() {
                    for id in rt.queues.drain_menu_ids() {
                        if let Some(action) = decode_action_id(&id) {
                            if action == TrayAction::Quit {
                                should_quit = true;
                                break;
                            }
                            dispatch_action(rt, action);
                        }
                    }
                }
            });
            if should_quit {
                // SAFETY: Signals the thread's `GetMessageW` loop to exit cleanly.
                unsafe { PostQuitMessage(0) };
            }
            LRESULT(0)
        }
        WM_CLOSE | WM_DESTROY => {
            // SAFETY: Ends the message loop when the hidden window is closed or destroyed.
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        // SAFETY: Forwards unhandled messages to the default window procedure.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn handle_gui_command(rt: &mut TrayRuntime, cmd: GuiCommand) {
    match cmd {
        GuiCommand::Refresh => {
            refresh_all(rt, false);
            rt.dashboard
                .set_feedback("Refreshed adapter, DNS, and ICS state.");
        }
        GuiCommand::ApplyDns { guid, profile } => {
            dispatch_action(rt, TrayAction::ApplyDns { guid, profile });
        }
        GuiCommand::ResetAdapter { guid } => {
            dispatch_action(rt, TrayAction::ResetAdapter { guid });
        }
        GuiCommand::EnableIcs {
            public_guid,
            private_guid,
        } => {
            dispatch_action(
                rt,
                TrayAction::EnableIcs {
                    public_guid,
                    private_guid,
                },
            );
        }
        GuiCommand::DisableIcs => dispatch_action(rt, TrayAction::DisableIcs),
        GuiCommand::FlushDns => dispatch_action(rt, TrayAction::FlushDns),
        GuiCommand::RestoreSnapshot => dispatch_action(rt, TrayAction::RestoreSnapshot),
        GuiCommand::RestoreInitialSnapshot => {
            dispatch_action(rt, TrayAction::RestoreInitialSnapshot)
        }
        GuiCommand::TestProfileLatency { key } => {
            spawn_latency_worker(rt, Some(key));
        }
        GuiCommand::TestAllLatencies => {
            spawn_latency_worker(rt, None);
        }
        GuiCommand::OpenConfig => dispatch_action(rt, TrayAction::OpenConfig),
        GuiCommand::OpenLogs => dispatch_action(rt, TrayAction::ViewLogs),
        GuiCommand::SaveProfile {
            key,
            display_name,
            mode,
            ipv4,
            ipv6,
            doh_mode,
            doh_template,
            dot_mode,
            dot_host,
        } => {
            let mut next = rt.config.clone();
            match next
                .upsert_profile(
                    &key,
                    &display_name,
                    &mode,
                    &ipv4,
                    &ipv6,
                    doh_mode,
                    &doh_template,
                    dot_mode,
                    &dot_host,
                )
                .and_then(|norm_key| next.save_atomic(&rt.config_path).map(|()| norm_key))
            {
                Ok(norm_key) => {
                    rt.config = next;
                    refresh_all(rt, false);
                    let msg = format!(
                        "Saved DNS profile `{norm_key}` to config.toml and updated tray menu."
                    );
                    append_tray_log(&rt.log_dir, "INFO", &msg);
                    rt.dashboard.set_feedback(&msg);
                }
                Err(err) => {
                    rt.dashboard
                        .set_feedback(&format!("Could not save profile: {err}"));
                }
            }
        }
        GuiCommand::SaveAndApplyProfile {
            key,
            display_name,
            mode,
            ipv4,
            ipv6,
            doh_mode,
            doh_template,
            dot_mode,
            dot_host,
            target_guid,
        } => {
            let mut next = rt.config.clone();
            match next
                .upsert_profile(
                    &key,
                    &display_name,
                    &mode,
                    &ipv4,
                    &ipv6,
                    doh_mode,
                    &doh_template,
                    dot_mode,
                    &dot_host,
                )
                .and_then(|norm_key| next.save_atomic(&rt.config_path).map(|()| norm_key))
            {
                Ok(norm_key) => {
                    rt.config = next;
                    refresh_all(rt, false);
                    if target_guid.trim().is_empty() {
                        let msg =
                            format!("Saved `{norm_key}`, but no adapter is selected to apply it.");
                        append_tray_log(&rt.log_dir, "INFO", &msg);
                        rt.dashboard.set_feedback(&msg);
                    } else {
                        let adapter_name = rt
                            .last_adapters
                            .iter()
                            .find(|a| a.id.guid == target_guid)
                            .map(|a| a.friendly_name.clone())
                            .unwrap_or_else(|| target_guid.clone());
                        let msg = format!("Saved `{norm_key}`. Applying to {adapter_name}…");
                        append_tray_log(&rt.log_dir, "INFO", &msg);
                        rt.dashboard.set_feedback(&msg);
                        dispatch_action(
                            rt,
                            TrayAction::ApplyDns {
                                guid: target_guid,
                                profile: norm_key,
                            },
                        );
                    }
                }
                Err(err) => {
                    rt.dashboard
                        .set_feedback(&format!("Could not save profile: {err}"));
                }
            }
        }
        GuiCommand::DeleteProfile { key } => {
            let mut next = rt.config.clone();
            match next
                .remove_profile(&key)
                .and_then(|()| next.save_atomic(&rt.config_path))
            {
                Ok(()) => {
                    rt.config = next;
                    refresh_all(rt, false);
                    let msg = format!("Deleted DNS profile `{}` from config.toml.", key.trim());
                    append_tray_log(&rt.log_dir, "INFO", &msg);
                    rt.dashboard.set_feedback(&msg);
                }
                Err(err) => {
                    rt.dashboard
                        .set_feedback(&format!("Could not delete profile: {err}"));
                }
            }
        }
        GuiCommand::SaveSettings {
            notify_drop,
            notify_up,
            confirm_uplink,
            revert_secs,
            restart_wait_ms,
            debounce_ms,
        } => {
            if !(MIN_DEBOUNCE_MS..=MAX_DEBOUNCE_MS).contains(&debounce_ms) {
                rt.dashboard.set_feedback(&format!(
                    "Debounce must be between {MIN_DEBOUNCE_MS} and {MAX_DEBOUNCE_MS} ms."
                ));
                return;
            }
            if !(MIN_RESTART_WAIT_MS..=MAX_RESTART_WAIT_MS).contains(&restart_wait_ms) {
                rt.dashboard.set_feedback(&format!(
                    "Restart wait delay must be between {MIN_RESTART_WAIT_MS} and {MAX_RESTART_WAIT_MS} ms."
                ));
                return;
            }
            let mut next = rt.config.clone();
            next.general.notify_on_link_drop = notify_drop;
            next.general.notify_on_link_up = notify_up;
            next.general.confirm_active_uplink_reset = confirm_uplink;
            next.general.reset_revert_timeout_secs = revert_secs;
            next.general.restart_wait_ms = restart_wait_ms;
            next.general.debounce_ms = debounce_ms;

            match next.save_atomic(&rt.config_path) {
                Ok(()) => {
                    rt.config = next;
                    refresh_all(rt, false);
                    let msg = "Saved settings to config.toml.".to_owned();
                    append_tray_log(&rt.log_dir, "INFO", &msg);
                    rt.dashboard.set_feedback(&msg);
                }
                Err(err) => {
                    rt.dashboard
                        .set_feedback(&format!("Could not save settings: {err}"));
                }
            }
        }
        GuiCommand::CreateDesktopShortcut => match create_desktop_shortcut() {
            Ok(path) => {
                let msg = format!("Created Desktop shortcut: {}", path.display());
                append_tray_log(&rt.log_dir, "INFO", &msg);
                rt.dashboard.set_feedback(&msg);
            }
            Err(err) => {
                rt.dashboard
                    .set_feedback(&format!("Could not create shortcut: {err}"));
            }
        },
        GuiCommand::CheckForUpdates => spawn_update_check_worker(rt),
        GuiCommand::InstallUpdate { release } => spawn_update_install_worker(rt, release),
    }
}

fn refresh_all(rt: &mut TrayRuntime, emit_link_alerts: bool) {
    let adapters = match rt.backend.list_adapters() {
        Ok(list) => list,
        Err(err) => {
            tracing::warn!(error = %err, "failed to refresh adapter list");
            return;
        }
    };
    let dns_configs = fetch_dns_configs(rt.backend.as_ref(), &adapters);
    let ics = rt.backend.get_ics_state().unwrap_or_default();
    let last_snapshot = load_snapshot(&rt.snapshot_path).ok();
    let initial_snapshot = load_snapshot(&initial_snapshot_path_for(&rt.snapshot_path)).ok();

    if emit_link_alerts {
        let transitions = detect_link_transitions(&rt.last_adapters, &adapters);
        for tr in transitions {
            if !tr.became_up && rt.config.general.notify_on_link_drop {
                let msg = format!(
                    "{} changed from {} to {}.",
                    tr.friendly_name, tr.previous, tr.current
                );
                tracing::warn!(adapter = %tr.friendly_name, guid = %tr.guid, "{msg}");
                show_balloon(rt.hwnd, "Network Link Dropped", &msg, BalloonLevel::Warning);
            } else if tr.became_up && rt.config.general.notify_on_link_up {
                let msg = format!("{} is back Up.", tr.friendly_name);
                tracing::info!(adapter = %tr.friendly_name, guid = %tr.guid, "{msg}");
                show_balloon(rt.hwnd, "Network Link Restored", &msg, BalloonLevel::Info);
            }
        }
    }

    match build_tray_visuals(&rt.config, &adapters, &dns_configs, &ics) {
        Ok((icon, tooltip, menu)) => {
            let _ = rt.tray_icon.set_icon(Some(icon));
            let _ = rt.tray_icon.set_tooltip(Some(tooltip));
            rt.tray_icon.set_menu(Some(Box::new(menu)));
        }
        Err(err) => {
            tracing::warn!(error = %err, "failed to rebuild tray menu");
        }
    }

    rt.dashboard.update_state(&DashboardState {
        config: &rt.config,
        adapters: &adapters,
        dns_configs: &dns_configs,
        ics: &ics,
        config_path: &rt.config_path,
        snapshot_path: &rt.snapshot_path,
        last_snapshot: last_snapshot.as_ref(),
        initial_snapshot: initial_snapshot.as_ref(),
    });
    rt.last_adapters = adapters;
}

fn build_tray_visuals(
    config: &AppConfig,
    adapters: &[AdapterInfo],
    dns_configs: &[(String, AdapterDnsConfig)],
    ics: &IcsState,
) -> Result<(Icon, String, Menu)> {
    let visible: Vec<&AdapterInfo> = adapters.iter().filter(|a| !a.is_loopback()).collect();
    let primary = select_primary_adapter(adapters);
    let ics_active = ics.public_adapter().is_some() || ics.private_adapter().is_some();
    let primary_up = primary.is_some_and(|a| a.status.is_up());

    let rgba = render_status_icon(!visible.is_empty(), primary_up, ics_active);
    let icon = Icon::from_rgba(rgba, 32, 32).context("failed to build tray RGBA icon")?;

    let header_text = match primary {
        Some(p) => {
            let dns_label = dns_configs
                .iter()
                .find(|(g, _)| g == &p.id.guid)
                .map(|(_, cfg)| format_dns_summary(cfg))
                .unwrap_or_else(|| {
                    if p.dhcp_v4_enabled {
                        "DHCP".to_owned()
                    } else {
                        "Custom".to_owned()
                    }
                });
            let speed = format_link_speed(p.link_speed_bps());
            format!(
                "{} — {} ({speed}) | DNS: {dns_label}",
                p.friendly_name, p.status
            )
        }
        None => "No network adapters detected".to_owned(),
    };
    let tooltip = if ics_active {
        format!("NetToggle RS [ICS Active]\n{header_text}")
    } else {
        format!("NetToggle RS\n{header_text}")
    };

    let menu = Menu::new();
    let _ = menu.append(&MenuItem::with_id(
        encode_action_id(&TrayAction::OpenDashboard),
        "Open NetToggle RS...",
        true,
        None,
    ));
    let _ = menu.append(&MenuItem::new(&header_text, false, None));
    let _ = menu.append(&PredefinedMenuItem::separator());

    for adapter in &visible {
        let submenu = Submenu::new(
            format!("{} ({})", adapter.friendly_name, adapter.status),
            true,
        );
        let ip_label = adapter
            .ipv4_addresses
            .first()
            .map(ToString::to_string)
            .or_else(|| adapter.ipv6_addresses.first().map(ToString::to_string))
            .unwrap_or_else(|| "No IP".to_owned());
        let dns_cfg = dns_configs
            .iter()
            .find(|(g, _)| g == &adapter.id.guid)
            .map(|(_, cfg)| cfg);
        let dns_summary = dns_cfg
            .map(format_dns_summary)
            .unwrap_or_else(|| "Unknown".to_owned());
        let status_item = MenuItem::new(
            format!(
                "Status: {} | IP: {ip_label} | DNS: {dns_summary}",
                adapter.status
            ),
            false,
            None,
        );
        let _ = submenu.append(&status_item);
        let _ = submenu.append(&PredefinedMenuItem::separator());

        for (key, spec) in &config.profiles {
            let checked = dns_cfg.is_some_and(|cfg| profile_matches_config(&spec.config, cfg));
            let id = encode_action_id(&TrayAction::ApplyDns {
                guid: adapter.id.guid.clone(),
                profile: key.clone(),
            });
            let item = CheckMenuItem::with_id(id, &spec.display_name, true, checked, None);
            let _ = submenu.append(&item);
        }

        let _ = submenu.append(&PredefinedMenuItem::separator());
        let reset_id = encode_action_id(&TrayAction::ResetAdapter {
            guid: adapter.id.guid.clone(),
        });
        let reset_label = if adapter.has_default_route {
            "Restart Adapter (Active Uplink)..."
        } else {
            "Restart Adapter"
        };
        let _ = submenu.append(&MenuItem::with_id(reset_id, reset_label, true, None));
        let _ = menu.append(&submenu);
    }

    let _ = menu.append(&PredefinedMenuItem::separator());

    let ics_menu = Submenu::new("Internet Sharing (ICS)", true);
    let mut added_pairs = 0usize;
    for preset in &config.ics_presets {
        let id = encode_action_id(&TrayAction::EnableIcs {
            public_guid: preset.public_adapter_guid.clone(),
            private_guid: preset.private_adapter_guid.clone(),
        });
        let _ = ics_menu.append(&MenuItem::with_id(
            id,
            format!("Preset: {}", preset.name),
            true,
            None,
        ));
        added_pairs = added_pairs.saturating_add(1);
    }
    if visible.len() >= 2 && added_pairs < MAX_QUICK_ICS_PAIRS {
        for pub_adapter in &visible {
            for priv_adapter in &visible {
                if pub_adapter.id.guid == priv_adapter.id.guid {
                    continue;
                }
                if added_pairs >= MAX_QUICK_ICS_PAIRS {
                    break;
                }
                let id = encode_action_id(&TrayAction::EnableIcs {
                    public_guid: pub_adapter.id.guid.clone(),
                    private_guid: priv_adapter.id.guid.clone(),
                });
                let label = format!(
                    "{} -> {}",
                    pub_adapter.friendly_name, priv_adapter.friendly_name
                );
                let is_active = ics
                    .public_adapter()
                    .is_some_and(|e| e.adapter_id.guid == pub_adapter.id.guid)
                    && ics
                        .private_adapter()
                        .is_some_and(|e| e.adapter_id.guid == priv_adapter.id.guid);
                let _ = ics_menu.append(&CheckMenuItem::with_id(id, label, true, is_active, None));
                added_pairs = added_pairs.saturating_add(1);
            }
        }
    }
    if added_pairs == 0 {
        let _ = ics_menu.append(&MenuItem::new("Need 2+ adapters to share", false, None));
    }
    let _ = ics_menu.append(&PredefinedMenuItem::separator());
    let _ = ics_menu.append(&MenuItem::with_id(
        encode_action_id(&TrayAction::DisableIcs),
        "Disable ICS",
        ics_active,
        None,
    ));
    let _ = menu.append(&ics_menu);

    let _ = menu.append(&MenuItem::with_id(
        encode_action_id(&TrayAction::FlushDns),
        "Flush DNS Cache",
        true,
        None,
    ));
    let _ = menu.append(&MenuItem::with_id(
        encode_action_id(&TrayAction::RestoreSnapshot),
        "Restore Last Snapshot",
        true,
        None,
    ));
    let _ = menu.append(&MenuItem::with_id(
        encode_action_id(&TrayAction::RestoreInitialSnapshot),
        "Restore Initial Backup",
        true,
        None,
    ));
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&MenuItem::with_id(
        encode_action_id(&TrayAction::ReloadConfig),
        "Reload Config",
        true,
        None,
    ));
    let _ = menu.append(&MenuItem::with_id(
        encode_action_id(&TrayAction::OpenConfig),
        "Open Config",
        true,
        None,
    ));
    let _ = menu.append(&MenuItem::with_id(
        encode_action_id(&TrayAction::ViewLogs),
        "View Logs",
        true,
        None,
    ));
    let _ = menu.append(&MenuItem::with_id(
        encode_action_id(&TrayAction::CheckForUpdates),
        "Check for Updates",
        true,
        None,
    ));
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&MenuItem::with_id(
        encode_action_id(&TrayAction::Quit),
        "Quit",
        true,
        None,
    ));

    Ok((icon, tooltip, menu))
}

fn dispatch_action(rt: &mut TrayRuntime, action: TrayAction) {
    match action {
        TrayAction::OpenDashboard => {
            refresh_all(rt, false);
            rt.dashboard.show_and_focus();
        }
        TrayAction::ReloadConfig => match AppConfig::load_or_default(&rt.config_path) {
            Ok(reloaded) => {
                rt.config = reloaded;
                refresh_all(rt, false);
                rt.dashboard
                    .set_feedback("Reloaded config.toml and refreshed tray menu.");
            }
            Err(err) => {
                let msg = format!("Failed to reload config.toml: {err}");
                rt.dashboard.set_feedback(&msg);
                show_balloon(rt.hwnd, "Config Error", &msg, BalloonLevel::Error);
            }
        },
        TrayAction::OpenConfig => {
            if !rt.config_path.exists() {
                if let Some(parent) = rt.config_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(&rt.config_path, include_str!("../config.example.toml"));
            }
            if let Err(err) = open_path_with_shell(&rt.config_path) {
                show_balloon(
                    rt.hwnd,
                    "Open Config Failed",
                    &err.to_string(),
                    BalloonLevel::Error,
                );
            }
        }
        TrayAction::ViewLogs => {
            let _ = fs::create_dir_all(&rt.log_dir);
            if let Err(err) = open_path_with_shell(&rt.log_dir) {
                show_balloon(
                    rt.hwnd,
                    "View Logs Failed",
                    &err.to_string(),
                    BalloonLevel::Error,
                );
            }
        }
        TrayAction::CheckForUpdates => spawn_update_check_worker(rt),
        TrayAction::ResetAdapter { guid } => {
            let adapter = rt.last_adapters.iter().find(|a| a.id.guid == guid);
            let is_active_uplink = adapter.is_some_and(|a| a.has_default_route);
            let friendly = adapter
                .map(|a| a.friendly_name.clone())
                .unwrap_or_else(|| "Unknown adapter".to_owned());
            if is_active_uplink
                && rt.config.general.confirm_active_uplink_reset
                && !confirm_active_uplink_reset(rt.hwnd, &friendly, &guid)
            {
                return;
            }
            spawn_mutation_worker(rt, TrayAction::ResetAdapter { guid }, is_active_uplink);
        }
        mutating => spawn_mutation_worker(rt, mutating, false),
    }
}

fn confirm_active_uplink_reset(hwnd: NotifyHwnd, friendly_name: &str, guid: &str) -> bool {
    let text = format!(
        "This will drop your active default route (internet connection).\n\nAdapter: {friendly_name}\nGUID: {guid}\n\nContinue restarting this adapter?"
    );
    let caption = "Confirm Active Uplink Restart";
    let (Ok(w_text), Ok(w_cap)) = (
        str_to_utf16_nul(&text, "dialog_text"),
        str_to_utf16_nul(caption, "dialog_caption"),
    ) else {
        return false;
    };
    // SAFETY: Buffers are NUL-terminated UTF-16 strings alive during `MessageBoxW`.
    let result = unsafe {
        MessageBoxW(
            Some(hwnd.as_hwnd()),
            PCWSTR::from_raw(w_text.as_ptr()),
            PCWSTR::from_raw(w_cap.as_ptr()),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        )
    };
    result == IDYES
}

fn spawn_mutation_worker(rt: &TrayRuntime, action: TrayAction, confirm_uplink: bool) {
    let backend = Arc::clone(&rt.backend);
    let config = rt.config.clone();
    let snapshot_path = rt.snapshot_path.clone();
    let queues = Arc::clone(&rt.queues);
    let hwnd = rt.hwnd;
    let log_dir = rt.log_dir.clone();

    let _ = thread::Builder::new()
        .name("nettoggle-tray-worker".to_owned())
        .spawn(move || {
            let launched_elevated = !is_process_elevated();
            let outcome = if launched_elevated {
                run_elevated_action(&action, confirm_uplink)
            } else {
                run_direct_action(backend.as_ref(), &config, &snapshot_path, &action)
            };

            let result = match outcome {
                Ok(msg) => {
                    append_tray_log(&log_dir, "INFO", &msg);
                    WorkerResult {
                        title: "NetToggle RS".to_owned(),
                        message: msg,
                        level: BalloonLevel::Info,
                    }
                }
                Err(err) => {
                    let text = err.to_string();
                    append_tray_log(&log_dir, "ERROR", &text);
                    WorkerResult {
                        title: "NetToggle RS Error".to_owned(),
                        message: text,
                        level: BalloonLevel::Error,
                    }
                }
            };
            queues.push_worker_result(result);
            hwnd.post(WM_WORKER_DONE);

            if launched_elevated {
                // Single deferred refresh so non-link changes (e.g. DNS profile) appear automatically.
                thread::sleep(Duration::from_secs(3));
                hwnd.post(WM_REFRESH_STATE);
            }
        });
}

fn apply_latency_updates(config: &mut AppConfig, updates: &[LatencyUpdate]) -> Vec<String> {
    let mut summary = Vec::new();
    for update in updates {
        let Some(spec) = config.profiles.get(&update.key) else {
            continue;
        };
        if !matches!(spec.config, crate::traits::DnsConfig::Static { .. }) {
            continue;
        }
        if config
            .set_profile_latency(&update.key, update.latency_ms, update.tested_unix)
            .is_ok()
        {
            let label = match update.latency_ms {
                Some(ms) => format!("{}: {ms} ms", update.key),
                None => format!("{}: timeout", update.key),
            };
            summary.push(label);
        }
    }
    summary
}

fn spawn_latency_worker(rt: &TrayRuntime, target_key: Option<String>) {
    let targets: Vec<(String, crate::traits::DnsConfig)> = match target_key {
        Some(key) => {
            let norm = key.trim().to_ascii_lowercase();
            match rt.config.profiles.get(&norm) {
                Some(spec) if matches!(spec.config, crate::traits::DnsConfig::Static { .. }) => {
                    vec![(norm, spec.config.clone())]
                }
                Some(_) => {
                    rt.dashboard.set_feedback(
                        "DHCP uses router-assigned DNS servers — select a static profile to test latency.",
                    );
                    return;
                }
                None => {
                    rt.dashboard
                        .set_feedback(&format!("Profile `{norm}` not found."));
                    return;
                }
            }
        }
        None => rt
            .config
            .profiles
            .iter()
            .filter(|(_, spec)| matches!(spec.config, crate::traits::DnsConfig::Static { .. }))
            .map(|(k, spec)| (k.clone(), spec.config.clone()))
            .collect(),
    };

    if targets.is_empty() {
        rt.dashboard
            .set_feedback("No static DNS profiles available to test.");
        return;
    }

    let queues = Arc::clone(&rt.queues);
    let hwnd = rt.hwnd;
    rt.dashboard
        .set_feedback("Testing DNS query latency (UDP/53)...");

    let _ = thread::Builder::new()
        .name("nettoggle-dns-ping".to_owned())
        .spawn(move || {
            let tested_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            let mut updates = Vec::with_capacity(targets.len());
            for (key, dns_cfg) in &targets {
                let res = test_profile_latency(dns_cfg, DEFAULT_DNS_PING_TIMEOUT);
                updates.push(LatencyUpdate {
                    key: key.clone(),
                    latency_ms: res.latency_ms,
                    tested_unix: tested_at,
                });
            }

            // Apply and persist on the UI thread inside `WM_WORKER_DONE` so `rt.config`
            // updates immediately without racing against concurrent GUI profile edits.
            queues.push_latency_updates(updates);
            hwnd.post(WM_WORKER_DONE);
        });
}

fn spawn_update_check_worker(rt: &TrayRuntime) {
    let queues = Arc::clone(&rt.queues);
    let hwnd = rt.hwnd;
    rt.dashboard.set_update_state(UpdateUiState::Checking);
    rt.dashboard
        .set_feedback("Checking GitHub Releases for updates...");

    let _ = thread::Builder::new()
        .name("nettoggle-update-check".to_owned())
        .spawn(move || {
            let result = check_for_update(env!("CARGO_PKG_VERSION"));
            queues.push_update_event(UpdateEvent::Checked(result));
            hwnd.post(WM_WORKER_DONE);
        });
}

fn spawn_update_install_worker(rt: &TrayRuntime, release: ReleaseInfo) {
    let queues = Arc::clone(&rt.queues);
    let hwnd = rt.hwnd;
    rt.dashboard.set_update_state(UpdateUiState::Installing {
        version: release.version.clone(),
    });
    rt.dashboard.set_feedback(&format!(
        "Downloading and verifying NetToggle RS v{}...",
        release.version
    ));

    let _ = thread::Builder::new()
        .name("nettoggle-update-install".to_owned())
        .spawn(move || {
            let result =
                download_and_install_update(&release, env!("CARGO_PKG_VERSION")).map(|path| {
                    format!(
                        "Updated to v{} at {} — restarting...",
                        release.version,
                        path.display()
                    )
                });
            queues.push_update_event(UpdateEvent::Installed { release, result });
            hwnd.post(WM_WORKER_DONE);
        });
}

/// Builds and strictly validates fixed CLI arguments for UAC-elevated helper execution.
///
/// Never forwards caller-supplied filesystem paths across the elevation boundary; the
/// elevated process resolves `%APPDATA%\NetToggle\snapshots\` itself.
pub fn build_elevated_action_args(
    action: &TrayAction,
    confirm_uplink: bool,
) -> Result<Option<Vec<String>>, BackendError> {
    let args = match action {
        TrayAction::ApplyDns { guid, profile } => {
            let norm_guid = normalize_guid(guid)?;
            let norm_profile =
                normalize_profile_key(profile).map_err(|err| BackendError::InvalidInput {
                    field: "profile",
                    detail: err.to_string(),
                })?;
            vec!["--apply-dns".to_owned(), norm_guid, norm_profile]
        }
        TrayAction::ResetAdapter { guid } => {
            let norm_guid = normalize_guid(guid)?;
            let mut v = vec!["--reset-adapter".to_owned(), norm_guid];
            if confirm_uplink {
                v.push("--confirm-active-uplink".to_owned());
            }
            v
        }
        TrayAction::EnableIcs {
            public_guid,
            private_guid,
        } => {
            let norm_pub = normalize_guid(public_guid)?;
            let norm_priv = normalize_guid(private_guid)?;
            if norm_pub == norm_priv {
                return Err(BackendError::InvalidInput {
                    field: "ics_adapters",
                    detail: "public and private adapters must be distinct".to_owned(),
                });
            }
            vec!["--ics-enable".to_owned(), norm_pub, norm_priv]
        }
        TrayAction::DisableIcs => vec!["--ics-disable".to_owned()],
        TrayAction::FlushDns => vec!["--flush-dns".to_owned()],
        TrayAction::RestoreSnapshot => vec!["--restore-snapshot".to_owned()],
        TrayAction::RestoreInitialSnapshot => vec!["--restore-initial".to_owned()],
        TrayAction::OpenDashboard
        | TrayAction::ReloadConfig
        | TrayAction::OpenConfig
        | TrayAction::ViewLogs
        | TrayAction::CheckForUpdates
        | TrayAction::Quit => return Ok(None),
    };
    Ok(Some(args))
}

fn run_elevated_action(action: &TrayAction, confirm_uplink: bool) -> Result<String, BackendError> {
    let Some(args) = build_elevated_action_args(action, confirm_uplink)? else {
        return Ok("No elevation needed.".to_owned());
    };
    relaunch_elevated(&args)?;
    Ok("Applied via elevated NetToggle RS helper (approve UAC prompt if shown).".to_owned())
}

fn run_direct_action(
    backend: &dyn NetworkBackend,
    config: &AppConfig,
    snapshot_path: &Path,
    action: &TrayAction,
) -> Result<String, BackendError> {
    match action {
        TrayAction::ApplyDns { guid, profile } => {
            let adapters = backend.list_adapters()?;
            let info = adapters
                .iter()
                .find(|a| a.id.guid == *guid)
                .ok_or_else(|| BackendError::AdapterNotFound {
                    selector: guid.clone(),
                })?;
            let resolved =
                config
                    .get_profile(profile)
                    .map_err(|err| BackendError::InvalidInput {
                        field: "profile",
                        detail: err.to_string(),
                    })?;
            if let Ok(snap) = capture_for_adapters(
                backend,
                std::slice::from_ref(info),
                format!("apply-dns:{profile}"),
            ) {
                let _ = save_mutation_snapshots(snapshot_path, &snap);
            }
            backend.apply_dns(&info.id, &resolved)?;
            backend.flush_dns()?;
            Ok(format!(
                "Applied DNS profile `{}` to {}.",
                resolved.name, info.friendly_name
            ))
        }
        TrayAction::ResetAdapter { guid } => {
            let adapters = backend.list_adapters()?;
            let info = adapters
                .iter()
                .find(|a| a.id.guid == *guid)
                .ok_or_else(|| BackendError::AdapterNotFound {
                    selector: guid.clone(),
                })?;
            let timeout = match config.general.reset_revert_timeout_secs {
                0 => None,
                secs => Some(secs),
            };
            backend.reset_adapter(&info.id, config.general.restart_wait_ms, timeout)?;
            Ok(format!("Restarted adapter {}.", info.friendly_name))
        }
        TrayAction::EnableIcs {
            public_guid,
            private_guid,
        } => {
            let adapters = backend.list_adapters()?;
            let public = adapters
                .iter()
                .find(|a| a.id.guid == *public_guid)
                .ok_or_else(|| BackendError::AdapterNotFound {
                    selector: public_guid.clone(),
                })?;
            let private = adapters
                .iter()
                .find(|a| a.id.guid == *private_guid)
                .ok_or_else(|| BackendError::AdapterNotFound {
                    selector: private_guid.clone(),
                })?;
            if let Ok(snap) = capture_snapshot(backend, "ics-enable") {
                let _ = save_mutation_snapshots(snapshot_path, &snap);
            }
            backend.enable_ics(&public.id, &private.id)?;
            Ok(format!(
                "Enabled ICS: {} -> {}.",
                public.friendly_name, private.friendly_name
            ))
        }
        TrayAction::DisableIcs => {
            if let Ok(snap) = capture_snapshot(backend, "ics-disable") {
                let _ = save_mutation_snapshots(snapshot_path, &snap);
            }
            backend.disable_ics()?;
            Ok("Disabled Internet Connection Sharing.".to_owned())
        }
        TrayAction::FlushDns => {
            backend.flush_dns()?;
            Ok("Flushed Windows DNS resolver cache.".to_owned())
        }
        TrayAction::RestoreSnapshot => {
            let snap = load_snapshot(snapshot_path).map_err(|err| BackendError::InvalidInput {
                field: "snapshot",
                detail: err.to_string(),
            })?;
            let count =
                restore_dns_snapshot(backend, &snap).map_err(|err| BackendError::InvalidInput {
                    field: "snapshot_restore",
                    detail: err.to_string(),
                })?;
            Ok(format!("Restored DNS snapshot for {count} adapter(s)."))
        }
        TrayAction::RestoreInitialSnapshot => {
            let init_path = initial_snapshot_path_for(snapshot_path);
            let snap = load_snapshot(&init_path).map_err(|err| BackendError::InvalidInput {
                field: "initial_snapshot",
                detail: format!(
                    "initial backup not found at `{}`: {err}",
                    init_path.display()
                ),
            })?;
            let count =
                restore_dns_snapshot(backend, &snap).map_err(|err| BackendError::InvalidInput {
                    field: "initial_snapshot_restore",
                    detail: err.to_string(),
                })?;
            Ok(format!(
                "Restored original initial backup for {count} adapter(s)."
            ))
        }
        TrayAction::OpenDashboard
        | TrayAction::ReloadConfig
        | TrayAction::OpenConfig
        | TrayAction::ViewLogs
        | TrayAction::CheckForUpdates
        | TrayAction::Quit => Ok("Handled on UI thread.".to_owned()),
    }
}

fn format_dns_summary(cfg: &AdapterDnsConfig) -> String {
    match &cfg.ipv4 {
        DnsFamilyConfig::Dhcp => "DHCP".to_owned(),
        DnsFamilyConfig::Static { servers } => servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        DnsFamilyConfig::Unavailable => match &cfg.ipv6 {
            DnsFamilyConfig::Dhcp => "DHCP (v6)".to_owned(),
            DnsFamilyConfig::Static { servers } => servers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            DnsFamilyConfig::Unavailable => "None".to_owned(),
        },
    }
}

fn profile_matches_config(profile: &crate::traits::DnsConfig, actual: &AdapterDnsConfig) -> bool {
    match profile {
        crate::traits::DnsConfig::Dhcp => {
            matches!(
                actual.ipv4,
                DnsFamilyConfig::Dhcp | DnsFamilyConfig::Unavailable
            ) && matches!(
                actual.ipv6,
                DnsFamilyConfig::Dhcp | DnsFamilyConfig::Unavailable
            )
        }
        crate::traits::DnsConfig::Static { ipv4, ipv6 } => {
            let v4_ok = match &actual.ipv4 {
                DnsFamilyConfig::Static { servers } => servers == ipv4,
                DnsFamilyConfig::Dhcp => ipv4.is_empty(),
                DnsFamilyConfig::Unavailable => true,
            };
            let v6_ok = match &actual.ipv6 {
                DnsFamilyConfig::Static { servers } => servers == ipv6,
                DnsFamilyConfig::Dhcp => ipv6.is_empty(),
                DnsFamilyConfig::Unavailable => true,
            };
            v4_ok && v6_ok
        }
    }
}

fn show_balloon(hwnd: NotifyHwnd, title: &str, message: &str, level: BalloonLevel) {
    let mut nid = NOTIFYICONDATAW {
        cbSize: u32::try_from(size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
        hWnd: hwnd.as_hwnd(),
        uFlags: NIF_GUID | NIF_INFO,
        guidItem: GUID::from_u128(TRAY_ICON_GUID),
        dwInfoFlags: match level {
            BalloonLevel::Info => NIIF_INFO,
            BalloonLevel::Warning => NIIF_WARNING,
            BalloonLevel::Error => NIIF_ERROR,
        },
        Anonymous: NOTIFYICONDATAW_0 { uTimeout: 4000 },
        ..NOTIFYICONDATAW::default()
    };
    copy_utf16_truncated(&mut nid.szInfoTitle, title);
    copy_utf16_truncated(&mut nid.szInfo, message);

    // SAFETY: `nid` has initialized `cbSize` and NUL-terminated fixed wide buffers.
    let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
}

fn copy_utf16_truncated(dest: &mut [u16], text: &str) {
    let max_units = dest.len().saturating_sub(1);
    for (slot, unit) in dest.iter_mut().take(max_units).zip(text.encode_utf16()) {
        *slot = unit;
    }
    if let Some(last) = dest.get_mut(max_units) {
        *last = 0;
    }
}

fn append_tray_log(log_dir: &Path, level: &str, message: &str) {
    let path = log_dir.join("nettoggle.log");
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "[{ts}] {level}: {message}");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::traits::DryRunBackend;

    #[test]
    fn action_id_roundtrips_every_variant() {
        let cases = vec![
            TrayAction::OpenDashboard,
            TrayAction::ReloadConfig,
            TrayAction::ApplyDns {
                guid: "11111111-2222-3333-4444-555555555551".to_owned(),
                profile: "cloudflare".to_owned(),
            },
            TrayAction::ResetAdapter {
                guid: "11111111-2222-3333-4444-555555555552".to_owned(),
            },
            TrayAction::EnableIcs {
                public_guid: "11111111-2222-3333-4444-555555555551".to_owned(),
                private_guid: "11111111-2222-3333-4444-555555555553".to_owned(),
            },
            TrayAction::DisableIcs,
            TrayAction::FlushDns,
            TrayAction::RestoreSnapshot,
            TrayAction::RestoreInitialSnapshot,
            TrayAction::OpenConfig,
            TrayAction::ViewLogs,
            TrayAction::CheckForUpdates,
            TrayAction::Quit,
        ];
        for action in cases {
            let encoded = encode_action_id(&action);
            assert_eq!(decode_action_id(&encoded), Some(action));
        }
        assert_eq!(decode_action_id("unknown|foo"), None);
    }

    #[test]
    fn render_status_icon_outputs_expected_rgba_size() {
        let up = render_status_icon(true, true, false);
        let ics = render_status_icon(true, true, true);
        let down = render_status_icon(true, false, false);
        assert_eq!(up.len(), 32 * 32 * 4);
        assert_eq!(ics.len(), 32 * 32 * 4);
        assert_eq!(down.len(), 32 * 32 * 4);
        assert_ne!(up, down);
        assert_ne!(up, ics);
        assert_eq!(up.get(3), Some(&0));
    }

    #[test]
    fn detect_link_transitions_tracks_drop_and_recovery_by_guid() {
        let prev = DryRunBackend::with_mock_adapters().list_adapters().unwrap();
        let mut curr = prev.clone();
        if let Some(eth) = curr.first_mut() {
            eth.status = OperationalStatus::Down;
        }
        if let Some(wifi) = curr.get_mut(1) {
            wifi.status = OperationalStatus::Up;
        }

        let transitions = detect_link_transitions(&prev, &curr);
        assert_eq!(transitions.len(), 2);
        assert!(!transitions.first().unwrap().became_up);
        assert!(transitions.get(1).unwrap().became_up);
    }

    #[test]
    fn copy_utf16_truncated_always_nul_terminates() {
        let mut buf = [0u16; 4];
        copy_utf16_truncated(&mut buf, "abcdefgh");
        assert_eq!(buf.last(), Some(&0));
    }

    #[test]
    fn apply_latency_updates_syncs_static_profiles_and_skips_dhcp_or_deleted() {
        let mut cfg = AppConfig::default();
        let updates = vec![
            LatencyUpdate {
                key: "cloudflare".to_owned(),
                latency_ms: Some(37),
                tested_unix: 1_766_570_000,
            },
            LatencyUpdate {
                key: "quad9".to_owned(),
                latency_ms: None,
                tested_unix: 1_766_570_000,
            },
            LatencyUpdate {
                key: "dhcp".to_owned(),
                latency_ms: None,
                tested_unix: 1_766_570_000,
            },
            LatencyUpdate {
                key: "deleted".to_owned(),
                latency_ms: Some(12),
                tested_unix: 1_766_570_000,
            },
        ];

        let summary = apply_latency_updates(&mut cfg, &updates);
        assert_eq!(summary, vec!["cloudflare: 37 ms", "quad9: timeout"]);
        assert_eq!(
            cfg.profiles.get("cloudflare").unwrap().last_latency_ms,
            Some(37)
        );
        assert_eq!(cfg.profiles.get("quad9").unwrap().last_latency_ms, None);
        assert_eq!(
            cfg.profiles.get("quad9").unwrap().last_latency_tested_unix,
            Some(1_766_570_000)
        );
        assert_eq!(
            cfg.profiles.get("dhcp").unwrap().last_latency_tested_unix,
            None
        );
    }

    #[test]
    fn elevated_action_args_omit_paths_and_reject_bad_inputs() {
        let dns_args = build_elevated_action_args(
            &TrayAction::ApplyDns {
                guid: "{11111111-2222-3333-4444-555555555551}".to_owned(),
                profile: "CloudFlare".to_owned(),
            },
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            dns_args,
            vec![
                "--apply-dns",
                "11111111-2222-3333-4444-555555555551",
                "cloudflare"
            ]
        );
        assert!(!dns_args.iter().any(|a| a.contains("snapshot-path")));

        let restore_args = build_elevated_action_args(&TrayAction::RestoreSnapshot, false)
            .unwrap()
            .unwrap();
        assert_eq!(restore_args, vec!["--restore-snapshot"]);

        assert!(
            build_elevated_action_args(
                &TrayAction::ApplyDns {
                    guid: "not-a-guid; calc".to_owned(),
                    profile: "cloudflare".to_owned(),
                },
                false
            )
            .is_err()
        );

        assert!(
            build_elevated_action_args(
                &TrayAction::ApplyDns {
                    guid: "11111111-2222-3333-4444-555555555551".to_owned(),
                    profile: "../evil".to_owned(),
                },
                false
            )
            .is_err()
        );

        assert!(
            build_elevated_action_args(
                &TrayAction::EnableIcs {
                    public_guid: "11111111-2222-3333-4444-555555555551".to_owned(),
                    private_guid: "11111111-2222-3333-4444-555555555551".to_owned(),
                },
                false
            )
            .is_err()
        );
    }
}
