//! Native Windows dashboard GUI for NetToggle RS.
//!
//! Styled with a dark command header (`#0B1120 -> #1E293B`), light slate canvas (`#F1F5F9`),
//! crisp white rounded cards (`#FFFFFF`), teal primary accents (`#005C55` / `#0F766E`),
//! custom-drawn owner-draw buttons/tabs/toggles, and double-buffered GDI card tables.
//! Zero Electron, zero WebView2, zero extra dependencies — keeps the binary under 2 MB.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context, Result};
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, CreateCompatibleBitmap,
    CreateCompatibleDC, CreateFontW, CreatePen, CreateSolidBrush, DEFAULT_CHARSET, DEFAULT_PITCH,
    DT_CENTER, DT_EDITCONTROL, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_RIGHT, DT_SINGLELINE,
    DT_VCENTER, DT_WORDBREAK, DeleteDC, DeleteObject, DrawTextW, Ellipse, EndPaint, FF_DONTCARE,
    FW_BOLD, FW_MEDIUM, FW_NORMAL, FW_SEMIBOLD, FillRect, GetStockObject, HBRUSH, HDC, HFONT,
    HGDIOBJ, InvalidateRect, LineTo, MoveToEx, NULL_BRUSH, OUT_DEFAULT_PRECIS, PAINTSTRUCT,
    PS_SOLID, RoundRect, SRCCOPY, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{
    DRAWITEMSTRUCT, ICC_STANDARD_CLASSES, ICC_WIN95_CLASSES, INITCOMMONCONTROLSEX,
    InitCommonControlsEx, ODS_DISABLED, ODS_FOCUS, ODS_SELECTED,
};
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow, SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, BS_OWNERDRAW, CB_ADDSTRING, CB_GETCURSEL, CB_RESETCONTENT, CB_SETCURSEL,
    CBN_SELCHANGE, CBS_DROPDOWNLIST, CBS_HASSTRINGS, CreateWindowExW, DefWindowProcW,
    DestroyWindow, ES_AUTOHSCROLL, ES_NUMBER, GetClientRect, GetWindowTextLengthW, GetWindowTextW,
    HICON, IDC_ARROW, IMAGE_ICON, LR_DEFAULTSIZE, LR_SHARED, LoadCursorW, LoadImageW,
    MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO, MessageBoxW, RegisterClassW, SW_HIDE, SW_RESTORE,
    SW_SHOW, SendMessageW, SetForegroundWindow, SetWindowTextW, ShowWindow, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_APP, WM_CLOSE, WM_COMMAND, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DRAWITEM,
    WM_ERASEBKGND, WM_LBUTTONDOWN, WM_MOUSEWHEEL, WM_PAINT, WM_SETFONT, WM_SETICON, WNDCLASSW,
    WS_BORDER, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU,
    WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};
use windows::core::PCWSTR;

use crate::adapters::{str_to_utf16_nul, u16_buf_to_string};
use crate::config::{
    AppConfig, build_mixed_servers, is_valid_doh_template, is_valid_dot_host, profile_category,
    profile_matches_filter, swap_primary_alternate,
};
use crate::snapshot::Snapshot;
use crate::system::is_process_elevated;
use crate::traits::{
    AdapterDnsConfig, AdapterInfo, DnsConfig, DnsFamilyConfig, DohMode, DohSettings, DotMode,
    DotSettings, IcsState, format_link_speed, select_primary_adapter,
};
use crate::updater::{ReleaseInfo, UpdateUiState};

const DASHBOARD_CLASS: &str = "NetToggleRsDashboard";
const DASHBOARD_TITLE: &str = "NetToggle RS — Network, DNS & ICS Manager";

/// Logical client canvas size at 96 DPI.
const CLIENT_W: i32 = 1104;
const CLIENT_H: i32 = 708;

/// Window message notifying `TrayRuntime` that the GUI queued one or more [`GuiCommand`] values.
pub const WM_GUI_COMMAND: u32 = WM_APP + 11;

// Win32 edit margin message (`EC_LEFTMARGIN | EC_RIGHTMARGIN`).
const EM_SETMARGINS: u32 = 0x00D3;
const EC_LEFTMARGIN: usize = 0x0001;
const EC_RIGHTMARGIN: usize = 0x0002;

// ---------------------------------------------------------------------------
// Control IDs
// ---------------------------------------------------------------------------
const ID_BTN_HDR_REFRESH: usize = 1001;
const ID_BTN_HDR_FLUSH: usize = 1002;
const ID_BTN_HDR_RESTORE: usize = 1003;
const ID_BTN_HDR_UPDATE: usize = 1004;

const ID_TAB_ADAPTERS: usize = 1010;
const ID_TAB_PROFILES: usize = 1011;
const ID_TAB_ICS: usize = 1012;
const ID_TAB_SETTINGS: usize = 1013;

// Tab 0: Network Adapters
const ID_CHK_LOOPBACK: usize = 2002;
const ID_CB_ADAPTER_PROFILE: usize = 2003;
const ID_BTN_ADAPTER_APPLY: usize = 2004;
const ID_BTN_ADAPTER_RESET: usize = 2005;
const ID_BTN_ADAPTER_REFRESH: usize = 2006;

// Tab 1: DNS Profiles
const ID_BTN_PRESET_ADGUARD: usize = 3010;
const ID_BTN_PRESET_ADGUARD_FAM: usize = 3011;
const ID_BTN_PRESET_CLOUDFLARE: usize = 3012;
const ID_BTN_PRESET_QUAD9: usize = 3013;
const ID_BTN_PRESET_GOOGLE: usize = 3014;
const ID_ED_PROF_KEY: usize = 3020;
const ID_ED_PROF_NAME: usize = 3021;
const ID_CB_PROF_MODE: usize = 3022;
const ID_ED_PROF_IPV4: usize = 3023;
const ID_ED_PROF_IPV6: usize = 3024;
const ID_CB_PROF_DOH_MODE: usize = 3025;
const ID_ED_PROF_DOH_TEMPLATE: usize = 3026;
const ID_CB_PROF_DOT_MODE: usize = 3027;
const ID_ED_PROF_DOT_HOST: usize = 3028;
const ID_BTN_PROF_SAVE: usize = 3030;
const ID_BTN_PROF_NEW: usize = 3031;
const ID_BTN_PROF_DELETE: usize = 3032;
const ID_BTN_PROF_APPLY: usize = 3033;
const ID_BTN_PROF_TEST: usize = 3034;
const ID_BTN_PROF_TEST_ALL: usize = 3035;
const ID_BTN_PROF_MIX: usize = 3040;
const ID_BTN_PROF_SWAP: usize = 3041;
const ID_BTN_CAT_ALL: usize = 3050;
const ID_BTN_CAT_ADBLOCK: usize = 3051;
const ID_BTN_CAT_FAMILY: usize = 3052;
const ID_BTN_CAT_ENCRYPTED: usize = 3053;
const ID_BTN_CAT_CUSTOM: usize = 3054;
const ID_BTN_SORT_PING: usize = 3055;

// Tab 2: ICS
const ID_CB_ICS_PUBLIC: usize = 4001;
const ID_CB_ICS_PRIVATE: usize = 4002;
const ID_BTN_ICS_ENABLE: usize = 4003;
const ID_BTN_ICS_DISABLE: usize = 4004;

// Tab 3: Snapshots & Settings
const ID_BTN_SET_RESTORE: usize = 5001;
const ID_BTN_SET_OPEN_CFG: usize = 5002;
const ID_BTN_SET_OPEN_LOGS: usize = 5003;
const ID_BTN_SET_SHORTCUT: usize = 5004;
const ID_BTN_SET_RESTORE_INIT: usize = 5005;
const ID_BTN_SET_CHECK_UPDATE: usize = 5006;
const ID_BTN_SET_INSTALL_UPDATE: usize = 5007;
const ID_CHK_NOTIFY_DROP: usize = 5010;
const ID_CHK_NOTIFY_UP: usize = 5011;
const ID_CHK_CONFIRM_UPLINK: usize = 5012;
const ID_ED_REVERT_SECS: usize = 5013;
const ID_ED_DEBOUNCE_MS: usize = 5014;
const ID_ED_RESTART_WAIT_MS: usize = 5015;
const ID_BTN_SET_SAVE: usize = 5020;

// ---------------------------------------------------------------------------
// Design System Color Tokens (matching the Stitch reference palette)
// ---------------------------------------------------------------------------
const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
}

const COLOR_CMD_BAR: COLORREF = rgb(11, 17, 32); // #0B1120
const COLOR_CMD_BAR_END: COLORREF = rgb(30, 41, 59); // #1E293B
const COLOR_CMD_BORDER: COLORREF = rgb(51, 65, 85); // #334155
const COLOR_CMD_TEXT: COLORREF = rgb(248, 250, 252); // #F8FAFC
const COLOR_CMD_MUTED: COLORREF = rgb(148, 163, 184); // #94A3B8
const COLOR_CMD_FOCUS: COLORREF = rgb(163, 250, 239); // #A3FAEF (12.18:1 on #1E293B)

const COLOR_PRIMARY: COLORREF = rgb(0, 92, 85); // #005C55
const COLOR_PRIMARY_HOVER: COLORREF = rgb(15, 118, 110); // #0F766E
const COLOR_PRIMARY_SOFT: COLORREF = rgb(230, 244, 242); // soft teal tint
const COLOR_PRIMARY_BADGE_BG: COLORREF = rgb(224, 242, 240);

const COLOR_MIX_ALT: COLORREF = rgb(0, 81, 213); // #0051D5 (6.69:1 vs white)
const COLOR_SECONDARY_SOFT: COLORREF = rgb(219, 225, 255); // #DBE1FF
const COLOR_SECONDARY_TEXT: COLORREF = rgb(0, 23, 75); // #00174B
const COLOR_ROW_SELECTED: COLORREF = rgb(238, 242, 255); // soft #DBE1FF/40

const COLOR_PAGE_BG: COLORREF = rgb(241, 245, 249); // #F1F5F9
const COLOR_CARD_BG: COLORREF = rgb(255, 255, 255); // #FFFFFF
const COLOR_INSET_BG: COLORREF = rgb(248, 250, 252); // #F8FAFC
const COLOR_NEUTRAL_BG: COLORREF = rgb(238, 242, 246); // #EEF2F6
const COLOR_BORDER: COLORREF = rgb(226, 232, 240); // #E2E8F0 (decorative dividers)
const COLOR_CONTROL_BORDER: COLORREF = rgb(118, 133, 153); // #768599 (3.76:1 vs #FFFFFF)
const COLOR_SHADOW: COLORREF = rgb(226, 232, 240); // subtle elevation border

const COLOR_TEXT_MAIN: COLORREF = rgb(15, 23, 42); // #0F172A
const COLOR_TEXT_MUTED: COLORREF = rgb(71, 85, 105); // #475569 (7.24:1 vs #F8FAFC)
const COLOR_TEXT_OUTLINE: COLORREF = rgb(82, 96, 113); // #526071 (5.71:1 vs #EEF2F6)

const COLOR_SUCCESS: COLORREF = rgb(21, 128, 61); // #15803D
const COLOR_SUCCESS_BG: COLORREF = rgb(220, 252, 231); // #DCFCE7
const COLOR_SUCCESS_TEXT: COLORREF = rgb(20, 83, 45); // #14532D

const COLOR_WARNING: COLORREF = rgb(180, 83, 9); // #B45309
const COLOR_WARNING_BG: COLORREF = rgb(254, 243, 199); // #FEF3C7
const COLOR_WARNING_TEXT: COLORREF = rgb(120, 53, 15); // #78350F

const COLOR_ERROR: COLORREF = rgb(186, 26, 26); // #BA1A1A
const COLOR_ERROR_BG: COLORREF = rgb(255, 218, 214); // #FFDAD6
const COLOR_ERROR_TEXT: COLORREF = rgb(147, 0, 10); // #93000A

const COLOR_STATUS_UP: COLORREF = rgb(34, 197, 94);
const COLOR_STATUS_ICS: COLORREF = rgb(245, 158, 11);
const COLOR_STATUS_DOWN: COLORREF = rgb(239, 68, 68);
const COLOR_STATUS_NONE: COLORREF = rgb(100, 116, 139);

// ---------------------------------------------------------------------------
// Public API (unchanged from v0.2.0)
// ---------------------------------------------------------------------------

/// Commands emitted from the Dashboard GUI back to `TrayRuntime`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GuiCommand {
    /// Re-query adapters, DNS modes, ICS state, and snapshot info.
    Refresh,
    /// Apply a DNS profile to an adapter identified by GUID.
    ApplyDns {
        /// Normalized adapter GUID.
        guid: String,
        /// Profile key.
        profile: String,
    },
    /// Restart (bounce) the adapter identified by GUID.
    ResetAdapter {
        /// Normalized adapter GUID.
        guid: String,
    },
    /// Enable ICS between the specified adapters.
    EnableIcs {
        /// Public uplink adapter GUID.
        public_guid: String,
        /// Private downstream adapter GUID.
        private_guid: String,
    },
    /// Disable ICS on all adapters.
    DisableIcs,
    /// Flush the Windows DNS resolver cache.
    FlushDns,
    /// Restore DNS settings from the last snapshot.
    RestoreSnapshot,
    /// Restore DNS settings from the immutable initial backup snapshot (`initial.json`).
    RestoreInitialSnapshot,
    /// Measure UDP/53 query latency for one DNS profile.
    TestProfileLatency {
        /// Normalized profile key.
        key: String,
    },
    /// Measure UDP/53 query latency for every static DNS profile.
    TestAllLatencies,
    /// Add or update a DNS profile and persist atomically to `config.toml`.
    SaveProfile {
        /// Profile key.
        key: String,
        /// User-visible display label.
        display_name: String,
        /// `"static"` or `"dhcp"`.
        mode: String,
        /// Comma-separated IPv4 list.
        ipv4: String,
        /// Comma-separated IPv6 list.
        ipv6: String,
        /// Optional DoH encryption mode.
        doh_mode: DohMode,
        /// Optional HTTPS DoH template URL.
        doh_template: String,
        /// Optional DoT encryption mode (`netsh dnsclient`, Windows 11 24H2+).
        dot_mode: DotMode,
        /// Optional DoT hostname (`host` or `host:853`).
        dot_host: String,
    },
    /// Validate, save atomically to `config.toml`, and apply to `target_guid`.
    SaveAndApplyProfile {
        /// Profile key.
        key: String,
        /// User-visible display label.
        display_name: String,
        /// `"static"` or `"dhcp"`.
        mode: String,
        /// Comma-separated IPv4 list.
        ipv4: String,
        /// Comma-separated IPv6 list.
        ipv6: String,
        /// Optional DoH encryption mode.
        doh_mode: DohMode,
        /// Optional HTTPS DoH template URL.
        doh_template: String,
        /// Optional DoT encryption mode (`netsh dnsclient`, Windows 11 24H2+).
        dot_mode: DotMode,
        /// Optional DoT hostname (`host` or `host:853`).
        dot_host: String,
        /// Normalized target adapter GUID.
        target_guid: String,
    },
    /// Remove a DNS profile from `config.toml`.
    DeleteProfile {
        /// Normalized profile key.
        key: String,
    },
    /// Persist updated `[general]` settings atomically to `config.toml`.
    SaveSettings {
        /// Notify on link drop.
        notify_drop: bool,
        /// Notify on link recovery.
        notify_up: bool,
        /// Confirm active uplink restart.
        confirm_uplink: bool,
        /// Auto-revert timeout seconds (`0` disables).
        revert_secs: u64,
        /// Delay between disable and enable during Restart Adapter (ms).
        restart_wait_ms: u64,
        /// Notification debounce window milliseconds.
        debounce_ms: u64,
    },
    /// Open `config.toml` in default editor.
    OpenConfig,
    /// Open logs directory.
    OpenLogs,
    /// Create a Desktop shortcut pointing directly at this executable.
    CreateDesktopShortcut,
    /// Check GitHub Releases for a newer version.
    CheckForUpdates,
    /// Download, verify, install, and relaunch an available release.
    InstallUpdate {
        /// Release metadata returned by GitHub Releases.
        release: ReleaseInfo,
    },
}

/// Snapshot of state pushed into the dashboard window when refreshing.
pub struct DashboardState<'a> {
    /// Active validated configuration.
    pub config: &'a AppConfig,
    /// Discovered network adapters.
    pub adapters: &'a [AdapterInfo],
    /// Per-adapter configured DNS settings keyed by GUID.
    pub dns_configs: &'a [(String, AdapterDnsConfig)],
    /// Current Windows ICS state.
    pub ics: &'a IcsState,
    /// Path to `config.toml`.
    pub config_path: &'a Path,
    /// Path to `last.json` snapshot.
    pub snapshot_path: &'a Path,
    /// Loaded last snapshot if present.
    pub last_snapshot: Option<&'a Snapshot>,
    /// Loaded immutable initial backup snapshot if present.
    pub initial_snapshot: Option<&'a Snapshot>,
}

/// Shared queue receiving [`GuiCommand`] values from the dashboard window procedure.
#[derive(Debug, Default)]
pub struct GuiCommandQueue {
    inner: Mutex<VecDeque<GuiCommand>>,
}

impl GuiCommandQueue {
    /// Creates an empty command queue.
    pub fn new() -> Self {
        Self::default()
    }

    fn push(&self, cmd: GuiCommand) {
        let mut q = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        q.push_back(cmd);
    }

    /// Drains all queued commands in FIFO order.
    pub fn drain(&self) -> Vec<GuiCommand> {
        let mut q = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        q.drain(..).collect()
    }
}

/// Owns a GDI handle and deletes it automatically on drop.
struct GdiObjectGuard(HGDIOBJ);

impl Drop for GdiObjectGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: `self.0` was created by a GDI `Create*` call and is deleted once.
            let _ = unsafe { DeleteObject(self.0) };
        }
    }
}

/// Cached profile row rendered in Tab 1 and referenced by Tab 0 preview.
#[derive(Clone, Debug)]
struct CachedProfile {
    key: String,
    display_name: String,
    config: DnsConfig,
    doh: DohSettings,
    dot: DotSettings,
    category: Option<String>,
    last_latency_ms: Option<u32>,
    last_latency_tested_unix: Option<u64>,
}

struct FontPack {
    headline: HFONT,
    _headline_g: GdiObjectGuard,
    title: HFONT,
    _title_g: GdiObjectGuard,
    body: HFONT,
    _body_g: GdiObjectGuard,
    body_semi: HFONT,
    _body_semi_g: GdiObjectGuard,
    small: HFONT,
    _small_g: GdiObjectGuard,
    small_bold: HFONT,
    _small_bold_g: GdiObjectGuard,
    mono: HFONT,
    _mono_g: GdiObjectGuard,
    mono_bold: HFONT,
    _mono_bold_g: GdiObjectGuard,
}

struct DashboardInternals {
    hwnd: HWND,
    notify_hwnd: HWND,
    commands: Arc<GuiCommandQueue>,
    dpi: u32,
    elevated: bool,

    fonts: FontPack,
    white_brush: HBRUSH,
    _white_brush_g: GdiObjectGuard,

    // Banner & footer state
    banner_subtitle: String,
    banner_color: COLORREF,
    footer_status: String,

    // Tab navigation
    tab_index: usize,
    tab_buttons: [HWND; 4],
    btn_hdr_restore: HWND,
    btn_hdr_update: HWND,
    populating: bool,

    // Tab 0: Network Adapters
    tab0_controls: Vec<HWND>,
    cb_adapter_profile: HWND,
    show_loopback: bool,
    selected_adapter_idx: usize,
    adapters_scroll: usize,
    visible_adapter_guids: Vec<String>,
    profile_keys: Vec<String>,

    // Tab 1: DNS Profiles
    tab1_controls: Vec<HWND>,
    ed_prof_key: HWND,
    ed_prof_name: HWND,
    cb_prof_mode: HWND,
    ed_prof_ipv4: HWND,
    ed_prof_ipv6: HWND,
    cb_prof_doh_mode: HWND,
    ed_prof_doh_template: HWND,
    cb_prof_dot_mode: HWND,
    ed_prof_dot_host: HWND,
    selected_profile_idx: Option<usize>,
    profiles_scroll: usize,
    active_category: String,
    sort_by_ping: bool,
    mix_mode: bool,
    mix_primary_key: Option<String>,
    mix_alternate_key: Option<String>,
    cat_buttons: [HWND; 5],
    btn_prof_mix: HWND,
    btn_prof_swap: HWND,
    btn_sort_ping: HWND,
    prof_feedback: String,
    prof_feedback_is_error: bool,
    cached_profiles: Vec<CachedProfile>,

    // Tab 2: ICS
    tab2_controls: Vec<HWND>,
    cb_ics_public: HWND,
    cb_ics_private: HWND,
    btn_ics_disable: HWND,
    ics_adapter_guids: Vec<String>,
    ics_service_available: bool,
    ics_active: bool,
    ics_public_label: String,
    ics_private_label: String,

    // Tab 3: Snapshots & Settings
    tab3_controls: Vec<HWND>,
    btn_set_restore: HWND,
    btn_set_restore_init: HWND,
    btn_set_check_update: HWND,
    btn_set_install_update: HWND,
    update_state: UpdateUiState,
    ed_revert_secs: HWND,
    ed_restart_wait_ms: HWND,
    ed_debounce_ms: HWND,
    notify_drop: bool,
    notify_up: bool,
    confirm_uplink: bool,
    snapshot_path_str: String,
    last_snap_reason: Option<String>,
    last_snap_time: Option<String>,
    last_snap_adapters: usize,
    init_snap_info: Option<String>,
    has_initial_snap: bool,
    has_last_snap: bool,

    // Cached state
    cached_adapters: Vec<AdapterInfo>,
    cached_dns: Vec<(String, AdapterDnsConfig)>,
}

thread_local! {
    static DASHBOARD_CELL: RefCell<Option<Box<DashboardInternals>>> = const { RefCell::new(None) };
}

/// Handle to the native Windows Dashboard GUI window owned by the tray UI thread.
pub struct DashboardWindow {
    hwnd: HWND,
}

impl DashboardWindow {
    /// Initializes Common Controls v6 / DPI awareness and creates the dashboard window.
    pub fn create(
        notify_hwnd: HWND,
        commands: Arc<GuiCommandQueue>,
        show_immediately: bool,
    ) -> Result<Self> {
        enable_dpi_awareness();
        init_common_controls();

        let class_name = str_to_utf16_nul(DASHBOARD_CLASS, "dashboard_class")
            .context("invalid dashboard window class")?;
        let title = str_to_utf16_nul(DASHBOARD_TITLE, "dashboard_title")
            .context("invalid dashboard title")?;
        // SAFETY: Passing `None` returns this executable's `HMODULE`.
        let hinstance: HINSTANCE = unsafe { GetModuleHandleW(None) }
            .context("GetModuleHandleW failed")?
            .into();

        // SAFETY: Loads the standard arrow cursor shared by the OS.
        let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default();
        // SAFETY: Loads embedded resource icon `1` if present.
        let app_icon = unsafe {
            LoadImageW(
                Some(hinstance),
                PCWSTR(1usize as *const u16),
                IMAGE_ICON,
                0,
                0,
                LR_DEFAULTSIZE | LR_SHARED,
            )
        }
        .ok()
        .map(|h| HICON(h.0))
        .unwrap_or_default();

        let wnd_class = WNDCLASSW {
            lpfnWndProc: Some(dashboard_wnd_proc),
            hInstance: hinstance,
            hCursor: cursor,
            hIcon: app_icon,
            lpszClassName: PCWSTR::from_raw(class_name.as_ptr()),
            ..WNDCLASSW::default()
        };
        // SAFETY: `class_name` is NUL-terminated and live during registration.
        unsafe { RegisterClassW(&wnd_class) };

        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
        let mut wr = RECT {
            left: 0,
            top: 0,
            right: CLIENT_W,
            bottom: CLIENT_H,
        };
        // SAFETY: Computes exact outer window size for the target client area.
        let _ = unsafe { AdjustWindowRectEx(&mut wr, style, false, WINDOW_EX_STYLE::default()) };
        let win_w = wr.right - wr.left;
        let win_h = wr.bottom - wr.top;

        // SAFETY: Creates the top-level dashboard window owned by this thread.
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE::default(),
                PCWSTR::from_raw(class_name.as_ptr()),
                PCWSTR::from_raw(title.as_ptr()),
                style,
                90,
                60,
                win_w,
                win_h,
                None,
                None,
                Some(hinstance),
                None,
            )
        }
        .context("CreateWindowExW failed for dashboard window")?;

        if !app_icon.0.is_null() {
            // SAFETY: Associates embedded application icon with window titlebar and taskbar.
            unsafe {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(0)),
                    Some(LPARAM(app_icon.0 as isize)),
                );
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(1)),
                    Some(LPARAM(app_icon.0 as isize)),
                );
            }
        }

        // SAFETY: Queries monitor DPI for this top-level window.
        let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
        if dpi != 96 {
            let mut wr_dpi = RECT {
                left: 0,
                top: 0,
                right: scale(CLIENT_W, dpi),
                bottom: scale(CLIENT_H, dpi),
            };
            // SAFETY: Adjusts outer window bounds to match scaled DPI client area.
            let _ = unsafe {
                AdjustWindowRectEx(&mut wr_dpi, style, false, WINDOW_EX_STYLE::default())
            };
            // SAFETY: Resizes window once right after creation for crisp HiDPI rendering.
            let _ = unsafe {
                windows::Win32::UI::WindowsAndMessaging::SetWindowPos(
                    hwnd,
                    None,
                    0,
                    0,
                    wr_dpi.right - wr_dpi.left,
                    wr_dpi.bottom - wr_dpi.top,
                    windows::Win32::UI::WindowsAndMessaging::SWP_NOMOVE
                        | windows::Win32::UI::WindowsAndMessaging::SWP_NOZORDER,
                )
            };
        }

        let internals = build_controls(hwnd, hinstance, notify_hwnd, commands, dpi)?;
        DASHBOARD_CELL.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(internals));
        });

        switch_tab_global(0);

        if show_immediately {
            // SAFETY: Standard Win32 show/focus.
            unsafe {
                let _ = ShowWindow(hwnd, SW_SHOW);
                let _ = SetForegroundWindow(hwnd);
            }
        }

        Ok(Self { hwnd })
    }

    /// Shows, restores, and brings the dashboard window to the foreground.
    pub fn show_and_focus(&self) {
        // SAFETY: Standard Win32 window restore and activation.
        unsafe {
            let _ = ShowWindow(self.hwnd, SW_RESTORE);
            let _ = ShowWindow(self.hwnd, SW_SHOW);
            let _ = SetForegroundWindow(self.hwnd);
            let _ = InvalidateRect(Some(self.hwnd), None, false);
        }
    }

    /// Refreshes displayed adapter, DNS profile, ICS, snapshot, and settings state.
    pub fn update_state(&self, state: &DashboardState<'_>) {
        DASHBOARD_CELL.with(|slot| {
            if let Ok(mut guard) = slot.try_borrow_mut()
                && let Some(d) = guard.as_mut()
            {
                apply_state(d, state);
            }
        });
        // SAFETY: Schedules double-buffered repaint of custom header, cards, badges, and tables.
        unsafe {
            let _ = InvalidateRect(Some(self.hwnd), None, false);
        }
    }

    /// Displays a status feedback message in the bottom bar (and tab 1 when relevant).
    pub fn set_feedback(&self, message: &str) {
        DASHBOARD_CELL.with(|slot| {
            if let Ok(mut guard) = slot.try_borrow_mut()
                && let Some(d) = guard.as_mut()
            {
                d.footer_status = message.to_owned();
                if d.tab_index == 1 {
                    d.prof_feedback = message.to_owned();
                    d.prof_feedback_is_error = message.starts_with("Could not")
                        || message.starts_with("Invalid")
                        || message.starts_with("Enter ")
                        || message.starts_with("Select ");
                }
            }
        });
        // SAFETY: Schedules repaint for updated footer/feedback text.
        unsafe {
            let _ = InvalidateRect(Some(self.hwnd), None, false);
        }
    }

    /// Updates software-update controls in the command header and Settings tab.
    pub fn set_update_state(&self, state: UpdateUiState) {
        DASHBOARD_CELL.with(|slot| {
            if let Ok(mut guard) = slot.try_borrow_mut()
                && let Some(d) = guard.as_mut()
            {
                d.update_state = state;
                sync_update_buttons(d);
            }
        });
        // SAFETY: Repaints status copy and header layout immediately.
        unsafe {
            let _ = InvalidateRect(Some(self.hwnd), None, false);
        }
    }

    /// Destroys the dashboard window and clears thread-local UI state.
    pub fn destroy(&self) {
        DASHBOARD_CELL.with(|slot| {
            let _ = slot.borrow_mut().take();
        });
        if !self.hwnd.0.is_null() {
            // SAFETY: Best-effort destroy during shutdown; safe if already destroyed.
            let _ = unsafe { DestroyWindow(self.hwnd) };
        }
    }
}

impl Drop for DashboardWindow {
    fn drop(&mut self) {
        self.destroy();
    }
}

// ---------------------------------------------------------------------------
// DPI, Font, and Control Builders
// ---------------------------------------------------------------------------

fn enable_dpi_awareness() {
    // SAFETY: Best-effort opt-in to Per-Monitor DPI v2 before creating windows.
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

fn init_common_controls() {
    let icc = INITCOMMONCONTROLSEX {
        dwSize: u32::try_from(size_of::<INITCOMMONCONTROLSEX>()).unwrap_or(0),
        dwICC: ICC_WIN95_CLASSES | ICC_STANDARD_CLASSES,
    };
    // SAFETY: Initializes standard Common Controls v6 classes.
    unsafe {
        let _ = InitCommonControlsEx(&icc);
    }
}

fn scale(px: i32, dpi: u32) -> i32 {
    ((px as i64 * dpi as i64 + 48) / 96) as i32
}

fn make_font(name: &str, px: i32, weight: i32, dpi: u32) -> Result<(HFONT, GdiObjectGuard)> {
    let wide = str_to_utf16_nul(name, "font_name")?;
    let height = -scale(px, dpi);
    // SAFETY: `wide` is NUL-terminated and live for `CreateFontW`.
    let font = unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            DEFAULT_PITCH.0 as u32 | FF_DONTCARE.0 as u32,
            PCWSTR::from_raw(wide.as_ptr()),
        )
    };
    Ok((font, GdiObjectGuard(HGDIOBJ(font.0))))
}

fn make_fonts(dpi: u32) -> Result<FontPack> {
    let (headline, _headline_g) = make_font("Segoe UI", 19, FW_SEMIBOLD.0 as i32, dpi)?;
    let (title, _title_g) = make_font("Segoe UI", 15, FW_SEMIBOLD.0 as i32, dpi)?;
    let (body, _body_g) = make_font("Segoe UI", 13, FW_NORMAL.0 as i32, dpi)?;
    let (body_semi, _body_semi_g) = make_font("Segoe UI", 13, FW_SEMIBOLD.0 as i32, dpi)?;
    let (small, _small_g) = make_font("Segoe UI", 12, FW_NORMAL.0 as i32, dpi)?;
    let (small_bold, _small_bold_g) = make_font("Segoe UI", 11, FW_BOLD.0 as i32, dpi)?;
    let (mono, _mono_g) = make_font("Consolas", 12, FW_NORMAL.0 as i32, dpi)?;
    let (mono_bold, _mono_bold_g) = make_font("Consolas", 13, FW_MEDIUM.0 as i32, dpi)?;
    Ok(FontPack {
        headline,
        _headline_g,
        title,
        _title_g,
        body,
        _body_g,
        body_semi,
        _body_semi_g,
        small,
        _small_g,
        small_bold,
        _small_bold_g,
        mono,
        _mono_g,
        mono_bold,
        _mono_bold_g,
    })
}

#[allow(clippy::too_many_arguments)]
fn create_owner_btn(
    parent: HWND,
    hinstance: HINSTANCE,
    caption: &str,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: usize,
    font: HFONT,
    dpi: u32,
) -> Result<HWND> {
    let cls = str_to_utf16_nul("BUTTON", "btn_cls")?;
    let txt = str_to_utf16_nul(caption, "btn_txt")?;
    // SAFETY: Creates an owner-drawn button child control owned by `parent`.
    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            PCWSTR::from_raw(cls.as_ptr()),
            PCWSTR::from_raw(txt.as_ptr()),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(BS_OWNERDRAW as u32),
            scale(x, dpi),
            scale(y, dpi),
            scale(w, dpi),
            scale(h, dpi),
            Some(parent),
            Some(windows::Win32::UI::WindowsAndMessaging::HMENU(
                id as *mut std::ffi::c_void,
            )),
            Some(hinstance),
            None,
        )
    }
    .with_context(|| format!("failed to create button `{caption}`"))?;
    // SAFETY: Assigns font owned by `DashboardInternals`.
    unsafe {
        let _ = SendMessageW(
            hwnd,
            WM_SETFONT,
            Some(WPARAM(font.0 as usize)),
            Some(LPARAM(1)),
        );
    }
    Ok(hwnd)
}

#[allow(clippy::too_many_arguments)]
fn create_edit(
    parent: HWND,
    hinstance: HINSTANCE,
    text: &str,
    extra_style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: usize,
    font: HFONT,
    dpi: u32,
) -> Result<HWND> {
    let cls = str_to_utf16_nul("EDIT", "edit_cls")?;
    let txt = str_to_utf16_nul(text, "edit_txt")?;
    // Flat borderless edit; rounded `#E2E8F0` frame is painted directly around it in `WM_PAINT`.
    // SAFETY: Creates a child EDIT control owned by `parent`.
    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            PCWSTR::from_raw(cls.as_ptr()),
            PCWSTR::from_raw(txt.as_ptr()),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(ES_AUTOHSCROLL as u32 | extra_style),
            scale(x + 8, dpi),
            scale(y + 5, dpi),
            scale(w - 16, dpi),
            scale(h - 10, dpi),
            Some(parent),
            Some(windows::Win32::UI::WindowsAndMessaging::HMENU(
                id as *mut std::ffi::c_void,
            )),
            Some(hinstance),
            None,
        )
    }
    .with_context(|| format!("failed to create edit control id={id}"))?;
    let margin = scale(2, dpi) as usize;
    // SAFETY: Assigns font and inner margins to child EDIT.
    unsafe {
        let _ = SendMessageW(
            hwnd,
            WM_SETFONT,
            Some(WPARAM(font.0 as usize)),
            Some(LPARAM(1)),
        );
        let _ = SendMessageW(
            hwnd,
            EM_SETMARGINS,
            Some(WPARAM(EC_LEFTMARGIN | EC_RIGHTMARGIN)),
            Some(LPARAM(((margin << 16) | margin) as isize)),
        );
    }
    Ok(hwnd)
}

#[allow(clippy::too_many_arguments)]
fn create_combo(
    parent: HWND,
    hinstance: HINSTANCE,
    x: i32,
    y: i32,
    w: i32,
    drop_h: i32,
    id: usize,
    font: HFONT,
    dpi: u32,
) -> Result<HWND> {
    let cls = str_to_utf16_nul("COMBOBOX", "cb_cls")?;
    let empty = str_to_utf16_nul("", "cb_empty")?;
    // SAFETY: Creates a child dropdown list COMBOBOX owned by `parent`.
    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            PCWSTR::from_raw(cls.as_ptr()),
            PCWSTR::from_raw(empty.as_ptr()),
            WS_CHILD
                | WS_VISIBLE
                | WS_TABSTOP
                | WS_VSCROLL
                | WS_BORDER
                | WINDOW_STYLE((CBS_DROPDOWNLIST | CBS_HASSTRINGS) as u32),
            scale(x, dpi),
            scale(y, dpi),
            scale(w, dpi),
            scale(drop_h, dpi),
            Some(parent),
            Some(windows::Win32::UI::WindowsAndMessaging::HMENU(
                id as *mut std::ffi::c_void,
            )),
            Some(hinstance),
            None,
        )
    }
    .with_context(|| format!("failed to create combobox id={id}"))?;
    // SAFETY: Assigns font owned by `DashboardInternals`.
    unsafe {
        let _ = SendMessageW(
            hwnd,
            WM_SETFONT,
            Some(WPARAM(font.0 as usize)),
            Some(LPARAM(1)),
        );
    }
    Ok(hwnd)
}

fn build_controls(
    hwnd: HWND,
    hinstance: HINSTANCE,
    notify_hwnd: HWND,
    commands: Arc<GuiCommandQueue>,
    dpi: u32,
) -> Result<DashboardInternals> {
    let fonts = make_fonts(dpi)?;
    // SAFETY: Creates a persistent white brush for native edit/combo backgrounds.
    let white_brush = unsafe { CreateSolidBrush(COLOR_CARD_BG) };
    let _white_brush_g = GdiObjectGuard(HGDIOBJ(white_brush.0));

    // Header command buttons (always visible)
    let _ = create_owner_btn(
        hwnd,
        hinstance,
        "Refresh",
        720,
        20,
        96,
        36,
        ID_BTN_HDR_REFRESH,
        fonts.body_semi,
        dpi,
    )?;
    let _ = create_owner_btn(
        hwnd,
        hinstance,
        "Flush DNS",
        826,
        20,
        104,
        36,
        ID_BTN_HDR_FLUSH,
        fonts.body_semi,
        dpi,
    )?;
    let btn_hdr_restore = create_owner_btn(
        hwnd,
        hinstance,
        "Restore Snapshot",
        940,
        20,
        140,
        36,
        ID_BTN_HDR_RESTORE,
        fonts.body_semi,
        dpi,
    )?;

    // Conditional header "Update Now" pill (hidden until a newer release is found)
    let btn_hdr_update = create_owner_btn(
        hwnd,
        hinstance,
        "Update Now",
        584,
        20,
        126,
        36,
        ID_BTN_HDR_UPDATE,
        fonts.body_semi,
        dpi,
    )?;
    // SAFETY: Hidden by default so header stays clean when already up to date.
    unsafe {
        let _ = ShowWindow(btn_hdr_update, SW_HIDE);
    }

    // Navigation pill tabs (always visible)
    let btn_tab0 = create_owner_btn(
        hwnd,
        hinstance,
        "Network Adapters",
        24,
        84,
        156,
        34,
        ID_TAB_ADAPTERS,
        fonts.body_semi,
        dpi,
    )?;
    let btn_tab1 = create_owner_btn(
        hwnd,
        hinstance,
        "DNS Profiles",
        188,
        84,
        124,
        34,
        ID_TAB_PROFILES,
        fonts.body_semi,
        dpi,
    )?;
    let btn_tab2 = create_owner_btn(
        hwnd,
        hinstance,
        "Internet Sharing (ICS)",
        320,
        84,
        178,
        34,
        ID_TAB_ICS,
        fonts.body_semi,
        dpi,
    )?;
    let btn_tab3 = create_owner_btn(
        hwnd,
        hinstance,
        "Snapshots & Settings",
        506,
        84,
        170,
        34,
        ID_TAB_SETTINGS,
        fonts.body_semi,
        dpi,
    )?;
    let tab_buttons = [btn_tab0, btn_tab1, btn_tab2, btn_tab3];

    // --- Tab 0: Network Adapters ---
    let chk_loopback = create_owner_btn(
        hwnd,
        hinstance,
        "Show loopback",
        436,
        264,
        124,
        26,
        ID_CHK_LOOPBACK,
        fonts.small,
        dpi,
    )?;
    let btn_adapter_refresh = create_owner_btn(
        hwnd,
        hinstance,
        "Refresh List",
        572,
        261,
        120,
        32,
        ID_BTN_ADAPTER_REFRESH,
        fonts.body_semi,
        dpi,
    )?;
    let cb_adapter_profile = create_combo(
        hwnd,
        hinstance,
        752,
        352,
        308,
        240,
        ID_CB_ADAPTER_PROFILE,
        fonts.body,
        dpi,
    )?;
    let btn_adapter_apply = create_owner_btn(
        hwnd,
        hinstance,
        "Apply DNS",
        752,
        542,
        308,
        38,
        ID_BTN_ADAPTER_APPLY,
        fonts.body_semi,
        dpi,
    )?;
    let btn_adapter_reset = create_owner_btn(
        hwnd,
        hinstance,
        "Restart Adapter",
        752,
        590,
        308,
        36,
        ID_BTN_ADAPTER_RESET,
        fonts.body_semi,
        dpi,
    )?;
    let tab0_controls = vec![
        chk_loopback,
        btn_adapter_refresh,
        cb_adapter_profile,
        btn_adapter_apply,
        btn_adapter_reset,
    ];

    // --- Tab 1: DNS Profiles ---
    let btn_prof_mix = create_owner_btn(
        hwnd,
        hinstance,
        "Mix 1/2",
        350,
        154,
        74,
        30,
        ID_BTN_PROF_MIX,
        fonts.small_bold,
        dpi,
    )?;
    let btn_prof_swap = create_owner_btn(
        hwnd,
        hinstance,
        "Swap 1↔2",
        436,
        154,
        82,
        30,
        ID_BTN_PROF_SWAP,
        fonts.small_bold,
        dpi,
    )?;
    let btn_prof_new = create_owner_btn(
        hwnd,
        hinstance,
        "+ New",
        530,
        154,
        88,
        30,
        ID_BTN_PROF_NEW,
        fonts.body_semi,
        dpi,
    )?;

    // Category filter chips (>= 24px height per WCAG 2.5.8)
    let btn_cat_all = create_owner_btn(
        hwnd,
        hinstance,
        "All",
        40,
        198,
        46,
        24,
        ID_BTN_CAT_ALL,
        fonts.small_bold,
        dpi,
    )?;
    let btn_cat_adblock = create_owner_btn(
        hwnd,
        hinstance,
        "Ad-Block",
        98,
        198,
        76,
        24,
        ID_BTN_CAT_ADBLOCK,
        fonts.small_bold,
        dpi,
    )?;
    let btn_cat_family = create_owner_btn(
        hwnd,
        hinstance,
        "Family",
        186,
        198,
        62,
        24,
        ID_BTN_CAT_FAMILY,
        fonts.small_bold,
        dpi,
    )?;
    let btn_cat_encrypted = create_owner_btn(
        hwnd,
        hinstance,
        "Encrypted",
        260,
        198,
        82,
        24,
        ID_BTN_CAT_ENCRYPTED,
        fonts.small_bold,
        dpi,
    )?;
    let btn_cat_custom = create_owner_btn(
        hwnd,
        hinstance,
        "Custom",
        354,
        198,
        70,
        24,
        ID_BTN_CAT_CUSTOM,
        fonts.small_bold,
        dpi,
    )?;
    let cat_buttons = [
        btn_cat_all,
        btn_cat_adblock,
        btn_cat_family,
        btn_cat_encrypted,
        btn_cat_custom,
    ];

    // Keyboard-focusable sortable PING column header
    let btn_sort_ping = create_owner_btn(
        hwnd,
        hinstance,
        "PING",
        380,
        231,
        72,
        28,
        ID_BTN_SORT_PING,
        fonts.small_bold,
        dpi,
    )?;

    let btn_prof_test_all = create_owner_btn(
        hwnd,
        hinstance,
        "Test All Pings",
        40,
        612,
        118,
        28,
        ID_BTN_PROF_TEST_ALL,
        fonts.small_bold,
        dpi,
    )?;
    let btn_p1 = create_owner_btn(
        hwnd,
        hinstance,
        "AdGuard",
        674,
        210,
        74,
        24,
        ID_BTN_PRESET_ADGUARD,
        fonts.small,
        dpi,
    )?;
    let btn_p2 = create_owner_btn(
        hwnd,
        hinstance,
        "Family",
        756,
        210,
        64,
        24,
        ID_BTN_PRESET_ADGUARD_FAM,
        fonts.small,
        dpi,
    )?;
    let btn_p3 = create_owner_btn(
        hwnd,
        hinstance,
        "Cloudflare",
        828,
        210,
        82,
        24,
        ID_BTN_PRESET_CLOUDFLARE,
        fonts.small,
        dpi,
    )?;
    let btn_p4 = create_owner_btn(
        hwnd,
        hinstance,
        "Quad9",
        918,
        210,
        64,
        24,
        ID_BTN_PRESET_QUAD9,
        fonts.small,
        dpi,
    )?;
    let btn_p5 = create_owner_btn(
        hwnd,
        hinstance,
        "Google",
        990,
        210,
        70,
        24,
        ID_BTN_PRESET_GOOGLE,
        fonts.small,
        dpi,
    )?;

    let ed_prof_key = create_edit(
        hwnd,
        hinstance,
        "",
        0,
        674,
        258,
        248,
        28,
        ID_ED_PROF_KEY,
        fonts.mono,
        dpi,
    )?;
    let cb_prof_mode = create_combo(
        hwnd,
        hinstance,
        934,
        258,
        126,
        120,
        ID_CB_PROF_MODE,
        fonts.body,
        dpi,
    )?;
    add_combo_item(cb_prof_mode, "Static");
    add_combo_item(cb_prof_mode, "DHCP");
    set_combo_sel(cb_prof_mode, 0);

    let ed_prof_name = create_edit(
        hwnd,
        hinstance,
        "",
        0,
        674,
        308,
        386,
        28,
        ID_ED_PROF_NAME,
        fonts.body,
        dpi,
    )?;
    let ed_prof_ipv4 = create_edit(
        hwnd,
        hinstance,
        "",
        0,
        674,
        358,
        386,
        28,
        ID_ED_PROF_IPV4,
        fonts.mono,
        dpi,
    )?;
    let ed_prof_ipv6 = create_edit(
        hwnd,
        hinstance,
        "",
        0,
        674,
        408,
        386,
        28,
        ID_ED_PROF_IPV6,
        fonts.mono,
        dpi,
    )?;
    let cb_prof_doh_mode = create_combo(
        hwnd,
        hinstance,
        674,
        458,
        136,
        140,
        ID_CB_PROF_DOH_MODE,
        fonts.body,
        dpi,
    )?;
    for label in ["Off", "Auto", "On (Fallback)", "Strict"] {
        add_combo_item(cb_prof_doh_mode, label);
    }
    set_combo_sel(cb_prof_doh_mode, 0);

    let ed_prof_doh_template = create_edit(
        hwnd,
        hinstance,
        "",
        0,
        822,
        458,
        238,
        28,
        ID_ED_PROF_DOH_TEMPLATE,
        fonts.mono,
        dpi,
    )?;

    let cb_prof_dot_mode = create_combo(
        hwnd,
        hinstance,
        674,
        508,
        136,
        140,
        ID_CB_PROF_DOT_MODE,
        fonts.body,
        dpi,
    )?;
    for label in ["Off", "Auto", "On (Fallback)", "Strict"] {
        add_combo_item(cb_prof_dot_mode, label);
    }
    set_combo_sel(cb_prof_dot_mode, 0);

    let ed_prof_dot_host = create_edit(
        hwnd,
        hinstance,
        "",
        0,
        822,
        508,
        238,
        28,
        ID_ED_PROF_DOT_HOST,
        fonts.mono,
        dpi,
    )?;

    let btn_prof_del = create_owner_btn(
        hwnd,
        hinstance,
        "Delete",
        674,
        594,
        68,
        36,
        ID_BTN_PROF_DELETE,
        fonts.body_semi,
        dpi,
    )?;
    let btn_prof_test = create_owner_btn(
        hwnd,
        hinstance,
        "Test Ping",
        752,
        594,
        82,
        36,
        ID_BTN_PROF_TEST,
        fonts.body_semi,
        dpi,
    )?;
    let btn_prof_save = create_owner_btn(
        hwnd,
        hinstance,
        "Save",
        844,
        594,
        68,
        36,
        ID_BTN_PROF_SAVE,
        fonts.body_semi,
        dpi,
    )?;
    let btn_prof_apply = create_owner_btn(
        hwnd,
        hinstance,
        "Save & Apply",
        922,
        594,
        138,
        36,
        ID_BTN_PROF_APPLY,
        fonts.body_semi,
        dpi,
    )?;

    let tab1_controls = vec![
        btn_prof_mix,
        btn_prof_swap,
        btn_prof_new,
        btn_cat_all,
        btn_cat_adblock,
        btn_cat_family,
        btn_cat_encrypted,
        btn_cat_custom,
        btn_sort_ping,
        btn_prof_test_all,
        btn_p1,
        btn_p2,
        btn_p3,
        btn_p4,
        btn_p5,
        ed_prof_key,
        cb_prof_mode,
        ed_prof_name,
        ed_prof_ipv4,
        ed_prof_ipv6,
        cb_prof_doh_mode,
        ed_prof_doh_template,
        cb_prof_dot_mode,
        ed_prof_dot_host,
        btn_prof_del,
        btn_prof_test,
        btn_prof_save,
        btn_prof_apply,
    ];

    // --- Tab 2: ICS ---
    let cb_ics_public = create_combo(
        hwnd,
        hinstance,
        64,
        376,
        258,
        180,
        ID_CB_ICS_PUBLIC,
        fonts.body,
        dpi,
    )?;
    let cb_ics_private = create_combo(
        hwnd,
        hinstance,
        414,
        376,
        258,
        180,
        ID_CB_ICS_PRIVATE,
        fonts.body,
        dpi,
    )?;
    let btn_ics_enable = create_owner_btn(
        hwnd,
        hinstance,
        "Enable Sharing",
        48,
        532,
        152,
        38,
        ID_BTN_ICS_ENABLE,
        fonts.body_semi,
        dpi,
    )?;
    let btn_ics_disable = create_owner_btn(
        hwnd,
        hinstance,
        "Disable ICS",
        212,
        532,
        136,
        38,
        ID_BTN_ICS_DISABLE,
        fonts.body_semi,
        dpi,
    )?;
    let tab2_controls = vec![
        cb_ics_public,
        cb_ics_private,
        btn_ics_enable,
        btn_ics_disable,
    ];

    // --- Tab 3: Snapshots & Settings ---
    let btn_set_restore = create_owner_btn(
        hwnd,
        hinstance,
        "Restore Last Snapshot",
        44,
        356,
        186,
        34,
        ID_BTN_SET_RESTORE,
        fonts.body_semi,
        dpi,
    )?;
    let btn_set_restore_init = create_owner_btn(
        hwnd,
        hinstance,
        "Restore Initial Backup",
        240,
        356,
        184,
        34,
        ID_BTN_SET_RESTORE_INIT,
        fonts.body_semi,
        dpi,
    )?;
    let btn_set_install_update = create_owner_btn(
        hwnd,
        hinstance,
        "Update Now",
        44,
        469,
        228,
        30,
        ID_BTN_SET_INSTALL_UPDATE,
        fonts.body_semi,
        dpi,
    )?;
    let btn_set_check_update = create_owner_btn(
        hwnd,
        hinstance,
        "Check for Updates",
        44,
        469,
        380,
        30,
        ID_BTN_SET_CHECK_UPDATE,
        fonts.body_semi,
        dpi,
    )?;
    let btn_set_cfg = create_owner_btn(
        hwnd,
        hinstance,
        "Open Config File",
        44,
        509,
        380,
        36,
        ID_BTN_SET_OPEN_CFG,
        fonts.body_semi,
        dpi,
    )?;
    let btn_set_logs = create_owner_btn(
        hwnd,
        hinstance,
        "Open Logs Folder",
        44,
        553,
        380,
        36,
        ID_BTN_SET_OPEN_LOGS,
        fonts.body_semi,
        dpi,
    )?;
    let btn_set_shortcut = create_owner_btn(
        hwnd,
        hinstance,
        "Create Desktop Shortcut",
        44,
        597,
        380,
        36,
        ID_BTN_SET_SHORTCUT,
        fonts.body_semi,
        dpi,
    )?;

    let chk_notify_drop = create_owner_btn(
        hwnd,
        hinstance,
        "",
        1002,
        259,
        44,
        24,
        ID_CHK_NOTIFY_DROP,
        fonts.small,
        dpi,
    )?;
    let chk_notify_up = create_owner_btn(
        hwnd,
        hinstance,
        "",
        1002,
        325,
        44,
        24,
        ID_CHK_NOTIFY_UP,
        fonts.small,
        dpi,
    )?;
    let chk_confirm_uplink = create_owner_btn(
        hwnd,
        hinstance,
        "",
        1002,
        391,
        44,
        24,
        ID_CHK_CONFIRM_UPLINK,
        fonts.small,
        dpi,
    )?;

    let ed_revert_secs = create_edit(
        hwnd,
        hinstance,
        "15",
        ES_NUMBER as u32,
        484,
        494,
        182,
        30,
        ID_ED_REVERT_SECS,
        fonts.mono_bold,
        dpi,
    )?;
    let ed_restart_wait_ms = create_edit(
        hwnd,
        hinstance,
        "800",
        ES_NUMBER as u32,
        681,
        494,
        182,
        30,
        ID_ED_RESTART_WAIT_MS,
        fonts.mono_bold,
        dpi,
    )?;
    let ed_debounce_ms = create_edit(
        hwnd,
        hinstance,
        "350",
        ES_NUMBER as u32,
        878,
        494,
        182,
        30,
        ID_ED_DEBOUNCE_MS,
        fonts.mono_bold,
        dpi,
    )?;
    let btn_set_save = create_owner_btn(
        hwnd,
        hinstance,
        "Save Settings",
        916,
        594,
        144,
        38,
        ID_BTN_SET_SAVE,
        fonts.body_semi,
        dpi,
    )?;

    let tab3_controls = vec![
        btn_set_restore,
        btn_set_restore_init,
        btn_set_check_update,
        btn_set_install_update,
        btn_set_cfg,
        btn_set_logs,
        btn_set_shortcut,
        chk_notify_drop,
        chk_notify_up,
        chk_confirm_uplink,
        ed_revert_secs,
        ed_restart_wait_ms,
        ed_debounce_ms,
        btn_set_save,
    ];

    Ok(DashboardInternals {
        hwnd,
        notify_hwnd,
        commands,
        dpi,
        elevated: is_process_elevated(),
        fonts,
        white_brush,
        _white_brush_g,
        banner_subtitle: "Scanning network adapters…".to_owned(),
        banner_color: COLOR_STATUS_NONE,
        footer_status: "Ready. Closing this window hides NetToggle RS to the system tray."
            .to_owned(),
        tab_index: 0,
        tab_buttons,
        btn_hdr_restore,
        btn_hdr_update,
        populating: false,
        tab0_controls,
        cb_adapter_profile,
        show_loopback: false,
        selected_adapter_idx: 0,
        adapters_scroll: 0,
        visible_adapter_guids: Vec::new(),
        profile_keys: Vec::new(),
        tab1_controls,
        ed_prof_key,
        ed_prof_name,
        cb_prof_mode,
        ed_prof_ipv4,
        ed_prof_ipv6,
        cb_prof_doh_mode,
        ed_prof_doh_template,
        cb_prof_dot_mode,
        ed_prof_dot_host,
        selected_profile_idx: None,
        profiles_scroll: 0,
        active_category: "All".to_owned(),
        sort_by_ping: false,
        mix_mode: false,
        mix_primary_key: None,
        mix_alternate_key: None,
        cat_buttons,
        btn_prof_mix,
        btn_prof_swap,
        btn_sort_ping,
        prof_feedback: "Select a profile to edit, test latency, or use Mix 1/2.".to_owned(),
        prof_feedback_is_error: false,
        cached_profiles: Vec::new(),
        tab2_controls,
        cb_ics_public,
        cb_ics_private,
        btn_ics_disable,
        ics_adapter_guids: Vec::new(),
        ics_service_available: false,
        ics_active: false,
        ics_public_label: "None".to_owned(),
        ics_private_label: "None".to_owned(),
        tab3_controls,
        btn_set_restore,
        btn_set_restore_init,
        btn_set_check_update,
        btn_set_install_update,
        update_state: UpdateUiState::Idle,
        ed_revert_secs,
        ed_restart_wait_ms,
        ed_debounce_ms,
        notify_drop: true,
        notify_up: false,
        confirm_uplink: true,
        snapshot_path_str: String::new(),
        last_snap_reason: None,
        last_snap_time: None,
        last_snap_adapters: 0,
        init_snap_info: None,
        has_initial_snap: false,
        has_last_snap: false,
        cached_adapters: Vec::new(),
        cached_dns: Vec::new(),
    })
}

fn switch_tab_global(index: usize) {
    DASHBOARD_CELL.with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut()
            && let Some(d) = guard.as_mut()
        {
            switch_tab(d, index);
        }
    });
}

fn switch_tab(d: &mut DashboardInternals, index: usize) {
    d.tab_index = index.min(3);
    let groups = [
        &d.tab0_controls,
        &d.tab1_controls,
        &d.tab2_controls,
        &d.tab3_controls,
    ];
    for (idx, controls) in groups.iter().enumerate() {
        let cmd = if idx == d.tab_index { SW_SHOW } else { SW_HIDE };
        for ctrl in *controls {
            // SAFETY: Shows/hides child controls owned by our dashboard window.
            unsafe {
                let _ = ShowWindow(*ctrl, cmd);
            }
        }
    }
    if d.tab_index == 3 {
        sync_update_buttons(d);
    }
    // Because the main window uses `WS_CLIPCHILDREN`, explicitly invalidate every
    // owner-drawn tab button so previously active tabs repaint as inactive immediately.
    for btn in &d.tab_buttons {
        // SAFETY: Invalidates valid child tab button owned by this window.
        unsafe {
            let _ = InvalidateRect(Some(*btn), None, false);
        }
    }
    // SAFETY: Triggers full double-buffered repaint for new tab layout.
    unsafe {
        let _ = InvalidateRect(Some(d.hwnd), None, false);
    }
}

fn sync_update_buttons(d: &DashboardInternals) {
    let dpi = d.dpi;
    let show_tab3 = d.tab_index == 3;
    let (avail_ver, busy) = match &d.update_state {
        UpdateUiState::Available(info) => (Some(info.version.as_str()), false),
        UpdateUiState::Checking | UpdateUiState::Installing { .. } => (None, true),
        _ => (None, false),
    };

    if let Some(ver) = avail_ver {
        set_text(d.btn_hdr_update, &format!("Update v{ver}"));
        set_text(d.btn_set_install_update, &format!("Update Now (v{ver})"));
        set_text(d.btn_set_check_update, "Check Again");
        // SAFETY: Moves Check Again beside Update Now and shows header pill.
        unsafe {
            let _ = ShowWindow(d.btn_hdr_update, SW_SHOW);
            let _ = EnableWindow(d.btn_hdr_update, true);
            let _ = InvalidateRect(Some(d.btn_hdr_update), None, false);
            let _ = InvalidateRect(Some(d.btn_hdr_restore), None, false);

            let _ = windows::Win32::UI::WindowsAndMessaging::MoveWindow(
                d.btn_set_check_update,
                scale(282, dpi),
                scale(469, dpi),
                scale(142, dpi),
                scale(30, dpi),
                true,
            );
            let _ = ShowWindow(
                d.btn_set_install_update,
                if show_tab3 { SW_SHOW } else { SW_HIDE },
            );
            let _ = EnableWindow(d.btn_set_install_update, true);
            let _ = ShowWindow(
                d.btn_set_check_update,
                if show_tab3 { SW_SHOW } else { SW_HIDE },
            );
            let _ = EnableWindow(d.btn_set_check_update, true);
            let _ = InvalidateRect(Some(d.btn_set_install_update), None, false);
            let _ = InvalidateRect(Some(d.btn_set_check_update), None, false);
        }
    } else {
        set_text(
            d.btn_set_check_update,
            if matches!(d.update_state, UpdateUiState::Checking) {
                "Checking…"
            } else if matches!(d.update_state, UpdateUiState::Installing { .. }) {
                "Installing Update…"
            } else {
                "Check for Updates"
            },
        );
        // SAFETY: Hides header pill and restores full-width Check for Updates button.
        unsafe {
            let _ = ShowWindow(d.btn_hdr_update, SW_HIDE);
            let _ = InvalidateRect(Some(d.btn_hdr_restore), None, false);
            let _ = ShowWindow(d.btn_set_install_update, SW_HIDE);
            let _ = windows::Win32::UI::WindowsAndMessaging::MoveWindow(
                d.btn_set_check_update,
                scale(44, dpi),
                scale(469, dpi),
                scale(380, dpi),
                scale(30, dpi),
                true,
            );
            let _ = ShowWindow(
                d.btn_set_check_update,
                if show_tab3 { SW_SHOW } else { SW_HIDE },
            );
            let _ = EnableWindow(d.btn_set_check_update, !busy);
            let _ = InvalidateRect(Some(d.btn_set_check_update), None, false);
        }
    }
}

// ---------------------------------------------------------------------------
// State Sync
// ---------------------------------------------------------------------------

fn apply_state(d: &mut DashboardInternals, state: &DashboardState<'_>) {
    d.populating = true;

    let prev_adapter_guid = d.visible_adapter_guids.get(d.selected_adapter_idx).cloned();
    let prev_profile_key = get_combo_sel(d.cb_adapter_profile)
        .and_then(|idx| d.profile_keys.get(idx))
        .cloned();
    let prev_editor_key = d
        .selected_profile_idx
        .and_then(|idx| d.cached_profiles.get(idx))
        .map(|p| p.key.clone());

    d.cached_adapters = state.adapters.to_vec();
    d.cached_dns = state.dns_configs.to_vec();

    let non_loopback_count = state.adapters.iter().filter(|a| !a.is_loopback()).count();
    let primary = select_primary_adapter(state.adapters);
    let ics_active = state.ics.public_adapter().is_some() || state.ics.private_adapter().is_some();

    match primary {
        Some(p) => {
            let speed = format_link_speed(p.link_speed_bps());
            let dns_mode = find_dns_cfg(&d.cached_dns, &p.id.guid)
                .map(format_dns_mode_short)
                .unwrap_or_else(|| {
                    if p.dhcp_v4_enabled {
                        "DHCP".to_owned()
                    } else {
                        "Static".to_owned()
                    }
                });
            d.banner_subtitle = format!(
                "{}  •  {} ({speed})  •  DNS: {dns_mode}",
                p.friendly_name, p.status
            );
            d.banner_color = if ics_active && p.status.is_up() {
                COLOR_STATUS_ICS
            } else if p.status.is_up() {
                COLOR_STATUS_UP
            } else {
                COLOR_STATUS_DOWN
            };
        }
        None => {
            d.banner_subtitle = "No active network adapters detected".to_owned();
            d.banner_color = COLOR_STATUS_NONE;
        }
    }
    let _ = non_loopback_count;

    // Visible adapter list & preserved selection
    rebuild_visible_adapters(d, prev_adapter_guid.as_deref());

    // Tab 0 DNS profile dropdown
    reset_combo(d.cb_adapter_profile);
    d.profile_keys.clear();
    for (key, spec) in &state.config.profiles {
        add_combo_item(
            d.cb_adapter_profile,
            &format!("{} ({key})", spec.display_name),
        );
        d.profile_keys.push(key.clone());
    }
    if let Some(prev) = prev_profile_key
        && let Some(pos) = d.profile_keys.iter().position(|k| k == &prev)
    {
        set_combo_sel(d.cb_adapter_profile, pos);
    } else if !d.profile_keys.is_empty() {
        set_combo_sel(d.cb_adapter_profile, 0);
    }

    // Tab 1 profiles cache (keeps selection stable when pings refresh)
    d.cached_profiles = state
        .config
        .profiles
        .iter()
        .map(|(key, spec)| CachedProfile {
            key: key.clone(),
            display_name: spec.display_name.clone(),
            config: spec.config.clone(),
            doh: spec.doh.clone(),
            dot: spec.dot.clone(),
            category: spec.category.clone(),
            last_latency_ms: spec.last_latency_ms,
            last_latency_tested_unix: spec.last_latency_tested_unix,
        })
        .collect();

    if let Some(key) = prev_editor_key {
        d.selected_profile_idx = d.cached_profiles.iter().position(|p| p.key == key);
    } else if d.selected_profile_idx.is_none() && !d.cached_profiles.is_empty() {
        d.selected_profile_idx = Some(0);
        load_selected_profile_into_form(d);
    }
    if let Some(idx) = d.selected_profile_idx
        && idx >= d.cached_profiles.len()
    {
        d.selected_profile_idx = None;
    }

    // Tab 2 ICS state
    d.ics_service_available = state.ics.service_available;
    d.ics_active = ics_active;
    d.ics_public_label = state
        .ics
        .public_adapter()
        .map(|e| e.friendly_name.clone())
        .unwrap_or_else(|| "None".to_owned());
    d.ics_private_label = state
        .ics
        .private_adapter()
        .map(|e| e.friendly_name.clone())
        .unwrap_or_else(|| "None".to_owned());
    // SAFETY: Enable/disable Disable ICS button based on live state.
    unsafe {
        let _ = EnableWindow(d.btn_ics_disable, ics_active);
    }

    reset_combo(d.cb_ics_public);
    reset_combo(d.cb_ics_private);
    d.ics_adapter_guids.clear();
    for adapter in state.adapters.iter().filter(|a| !a.is_loopback()) {
        let label = format!("{} ({})", adapter.friendly_name, adapter.status);
        add_combo_item(d.cb_ics_public, &label);
        add_combo_item(d.cb_ics_private, &label);
        d.ics_adapter_guids.push(adapter.id.guid.clone());
    }
    if !d.ics_adapter_guids.is_empty() {
        set_combo_sel(d.cb_ics_public, 0);
        let priv_idx = if d.ics_adapter_guids.len() >= 2 { 1 } else { 0 };
        set_combo_sel(d.cb_ics_private, priv_idx);
    }

    // Tab 3 Snapshot & Settings
    d.snapshot_path_str = state.snapshot_path.to_string_lossy().into_owned();
    d.has_last_snap = state.last_snapshot.is_some();
    if let Some(snap) = state.last_snapshot {
        d.last_snap_reason = Some(snap.reason.clone());
        d.last_snap_time = Some(format_unix_utc(snap.created_at_unix_secs));
        d.last_snap_adapters = snap.adapters.len();
    } else {
        d.last_snap_reason = None;
        d.last_snap_time = None;
        d.last_snap_adapters = 0;
    }

    d.has_initial_snap = state.initial_snapshot.is_some();
    d.init_snap_info = state.initial_snapshot.map(|snap| {
        format!(
            "Saved {} • {} adapter(s) ({})",
            format_unix_utc(snap.created_at_unix_secs),
            snap.adapters.len(),
            snap.reason
        )
    });
    // SAFETY: Enable restore buttons only when corresponding snapshots exist.
    unsafe {
        let _ = EnableWindow(d.btn_set_restore, d.has_last_snap);
        let _ = EnableWindow(d.btn_set_restore_init, d.has_initial_snap);
    }

    d.notify_drop = state.config.general.notify_on_link_drop;
    d.notify_up = state.config.general.notify_on_link_up;
    d.confirm_uplink = state.config.general.confirm_active_uplink_reset;
    set_text(
        d.ed_revert_secs,
        &state.config.general.reset_revert_timeout_secs.to_string(),
    );
    set_text(
        d.ed_restart_wait_ms,
        &state.config.general.restart_wait_ms.to_string(),
    );
    set_text(
        d.ed_debounce_ms,
        &state.config.general.debounce_ms.to_string(),
    );

    d.populating = false;
}

fn rebuild_visible_adapters(d: &mut DashboardInternals, prefer_guid: Option<&str>) {
    d.visible_adapter_guids = d
        .cached_adapters
        .iter()
        .filter(|a| d.show_loopback || !a.is_loopback())
        .map(|a| a.id.guid.clone())
        .collect();
    if let Some(guid) = prefer_guid
        && let Some(pos) = d.visible_adapter_guids.iter().position(|g| g == guid)
    {
        d.selected_adapter_idx = pos;
    } else if d.selected_adapter_idx >= d.visible_adapter_guids.len() {
        d.selected_adapter_idx = 0;
    }
    let max_scroll = d.visible_adapter_guids.len().saturating_sub(5);
    d.adapters_scroll = d.adapters_scroll.min(max_scroll);
}

fn selected_adapter<'a>(d: &'a DashboardInternals) -> Option<&'a AdapterInfo> {
    let guid = d.visible_adapter_guids.get(d.selected_adapter_idx)?;
    d.cached_adapters.iter().find(|a| &a.id.guid == guid)
}

fn find_dns_cfg<'a>(
    list: &'a [(String, AdapterDnsConfig)],
    guid: &str,
) -> Option<&'a AdapterDnsConfig> {
    list.iter().find(|(g, _)| g == guid).map(|(_, cfg)| cfg)
}

fn format_dns_mode_short(cfg: &AdapterDnsConfig) -> String {
    match &cfg.ipv4 {
        DnsFamilyConfig::Dhcp => match &cfg.ipv6 {
            DnsFamilyConfig::Static { .. } => "DHCP / Static v6".to_owned(),
            _ => "DHCP".to_owned(),
        },
        DnsFamilyConfig::Static { .. } => "Static".to_owned(),
        DnsFamilyConfig::Unavailable => match &cfg.ipv6 {
            DnsFamilyConfig::Static { .. } => "Static v6".to_owned(),
            DnsFamilyConfig::Dhcp => "DHCP v6".to_owned(),
            DnsFamilyConfig::Unavailable => "None".to_owned(),
        },
    }
}

fn join_or_dash<T: ToString>(items: &[T]) -> String {
    if items.is_empty() {
        "—".to_owned()
    } else {
        items
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn join_csv<T: ToString>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Converts Unix seconds into a readable UTC timestamp (`Dec 24, 2026 • 10:15 UTC`).
pub fn format_unix_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;

    // Howard Hinnant civil_from_days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mon_name = months
        .get(usize::try_from(m.saturating_sub(1)).unwrap_or(0))
        .copied()
        .unwrap_or("Jan");
    format!("{mon_name} {d}, {year} • {hour:02}:{min:02} UTC")
}

fn load_selected_profile_into_form(d: &mut DashboardInternals) {
    let Some(idx) = d.selected_profile_idx else {
        return;
    };
    let Some(prof) = d.cached_profiles.get(idx).cloned() else {
        return;
    };
    set_text(d.ed_prof_key, &prof.key);
    set_text(d.ed_prof_name, &prof.display_name);
    match prof.config {
        DnsConfig::Dhcp => {
            set_combo_sel(d.cb_prof_mode, 1);
            set_text(d.ed_prof_ipv4, "");
            set_text(d.ed_prof_ipv6, "");
            set_combo_sel(d.cb_prof_doh_mode, 0);
            set_text(d.ed_prof_doh_template, "");
            set_combo_sel(d.cb_prof_dot_mode, 0);
            set_text(d.ed_prof_dot_host, "");
            set_ip_fields_enabled(d, false);
        }
        DnsConfig::Static { ipv4, ipv6 } => {
            set_combo_sel(d.cb_prof_mode, 0);
            set_text(d.ed_prof_ipv4, &join_csv(&ipv4));
            set_text(d.ed_prof_ipv6, &join_csv(&ipv6));
            set_combo_sel(d.cb_prof_doh_mode, doh_mode_to_combo_index(prof.doh.mode));
            set_text(
                d.ed_prof_doh_template,
                prof.doh.template.as_deref().unwrap_or(""),
            );
            set_combo_sel(d.cb_prof_dot_mode, dot_mode_to_combo_index(prof.dot.mode));
            set_text(d.ed_prof_dot_host, prof.dot.host.as_deref().unwrap_or(""));
            set_ip_fields_enabled(d, true);
        }
    }
    d.prof_feedback = format!("Editing “{}” — click Save or Save & Apply.", prof.key);
    d.prof_feedback_is_error = false;
}

fn filtered_profile_indices(d: &DashboardInternals) -> Vec<usize> {
    let mut out: Vec<usize> = d
        .cached_profiles
        .iter()
        .enumerate()
        .filter(|(_, p)| {
            let spec = crate::config::ProfileSpec {
                display_name: p.display_name.clone(),
                config: p.config.clone(),
                doh: p.doh.clone(),
                dot: p.dot.clone(),
                category: p.category.clone(),
                last_latency_ms: p.last_latency_ms,
                last_latency_tested_unix: p.last_latency_tested_unix,
            };
            profile_matches_filter(&p.key, &spec, &d.active_category)
        })
        .map(|(idx, _)| idx)
        .collect();
    if d.sort_by_ping {
        out.sort_by(|&a, &b| {
            let pa = d.cached_profiles.get(a);
            let pb = d.cached_profiles.get(b);
            match (pa, pb) {
                (Some(x), Some(y)) => (
                    x.last_latency_ms.is_none(),
                    x.last_latency_ms.unwrap_or(u32::MAX),
                    x.key.as_str(),
                )
                    .cmp(&(
                        y.last_latency_ms.is_none(),
                        y.last_latency_ms.unwrap_or(u32::MAX),
                        y.key.as_str(),
                    )),
                _ => std::cmp::Ordering::Equal,
            }
        });
    }
    out
}

fn cached_profile_category(p: &CachedProfile) -> String {
    let spec = crate::config::ProfileSpec {
        display_name: p.display_name.clone(),
        config: p.config.clone(),
        doh: p.doh.clone(),
        dot: p.dot.clone(),
        category: p.category.clone(),
        last_latency_ms: p.last_latency_ms,
        last_latency_tested_unix: p.last_latency_tested_unix,
    };
    profile_category(&p.key, &spec).to_owned()
}

fn invalidate_tab1_buttons(d: &DashboardInternals) {
    // SAFETY: Explicitly invalidates owner-drawn Tab 1 controls under `WS_CLIPCHILDREN`.
    unsafe {
        for btn in &d.cat_buttons {
            let _ = InvalidateRect(Some(*btn), None, false);
        }
        let _ = InvalidateRect(Some(d.btn_prof_mix), None, false);
        let _ = InvalidateRect(Some(d.btn_prof_swap), None, false);
        let _ = InvalidateRect(Some(d.btn_sort_ping), None, false);
    }
}

fn populate_mixed_into_editor(d: &mut DashboardInternals, key1: &str, key2: &str) {
    let Some(p1) = d.cached_profiles.iter().find(|p| p.key == key1).cloned() else {
        return;
    };
    let Some(p2) = d.cached_profiles.iter().find(|p| p.key == key2).cloned() else {
        return;
    };
    let (v4, v6) = build_mixed_servers(&p1.config, &p2.config);
    let mix_key = format!(
        "mix-{}-{}",
        sanitize_key_part(&p1.key),
        sanitize_key_part(&p2.key)
    );
    let n1 = p1.display_name.split(['(', ' ']).next().unwrap_or(&p1.key);
    let n2 = p2.display_name.split(['(', ' ']).next().unwrap_or(&p2.key);
    let mix_name = format!("{n1} + {n2}");

    set_text(d.ed_prof_key, &mix_key);
    set_text(d.ed_prof_name, &mix_name);
    set_combo_sel(d.cb_prof_mode, 0);
    set_text(d.ed_prof_ipv4, &join_csv(&v4));
    set_text(d.ed_prof_ipv6, &join_csv(&v6));
    set_combo_sel(d.cb_prof_doh_mode, 0);
    set_text(d.ed_prof_doh_template, "");
    set_combo_sel(d.cb_prof_dot_mode, 0);
    set_text(d.ed_prof_dot_host, "");
    set_ip_fields_enabled(d, true);
    d.selected_profile_idx = None;
    d.prof_feedback = format!("Mix ready: #1 {n1} + #2 {n2} (DoH/DoT off)");
    d.prof_feedback_is_error = false;
}

fn sanitize_key_part(raw: &str) -> String {
    raw.bytes()
        .filter(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        .take(12)
        .map(|b| (b as char).to_ascii_lowercase())
        .collect()
}

fn fill_preset(
    d: &mut DashboardInternals,
    key: &str,
    name: &str,
    ipv4: &str,
    ipv6: &str,
    doh_template: &str,
    dot_host: &str,
) {
    set_text(d.ed_prof_key, key);
    set_text(d.ed_prof_name, name);
    set_combo_sel(d.cb_prof_mode, 0);
    set_text(d.ed_prof_ipv4, ipv4);
    set_text(d.ed_prof_ipv6, ipv6);
    set_combo_sel(
        d.cb_prof_doh_mode,
        doh_mode_to_combo_index(DohMode::AutoFallback),
    );
    set_text(d.ed_prof_doh_template, doh_template);
    set_combo_sel(d.cb_prof_dot_mode, dot_mode_to_combo_index(DotMode::Off));
    set_text(d.ed_prof_dot_host, dot_host);
    set_ip_fields_enabled(d, true);
    d.prof_feedback = format!("Loaded `{name}` (DoH + DoT preset) — click Save or Save & Apply.");
    d.prof_feedback_is_error = false;
    // SAFETY: Triggers repaint for feedback text.
    unsafe {
        let _ = InvalidateRect(Some(d.hwnd), None, false);
    }
}

const fn doh_mode_to_combo_index(mode: DohMode) -> usize {
    match mode {
        DohMode::Off => 0,
        DohMode::Auto => 1,
        DohMode::AutoFallback => 2,
        DohMode::Strict => 3,
    }
}

const fn combo_index_to_doh_mode(index: Option<usize>) -> DohMode {
    match index {
        Some(1) => DohMode::Auto,
        Some(2) => DohMode::AutoFallback,
        Some(3) => DohMode::Strict,
        _ => DohMode::Off,
    }
}

const fn dot_mode_to_combo_index(mode: DotMode) -> usize {
    match mode {
        DotMode::Off => 0,
        DotMode::Auto => 1,
        DotMode::AutoFallback => 2,
        DotMode::Strict => 3,
    }
}

const fn combo_index_to_dot_mode(index: Option<usize>) -> DotMode {
    match index {
        Some(1) => DotMode::Auto,
        Some(2) => DotMode::AutoFallback,
        Some(3) => DotMode::Strict,
        _ => DotMode::Off,
    }
}

fn set_ip_fields_enabled(d: &DashboardInternals, enabled: bool) {
    // SAFETY: Standard Win32 enable/disable on child edit/combo controls.
    unsafe {
        let _ = EnableWindow(d.ed_prof_ipv4, enabled);
        let _ = EnableWindow(d.ed_prof_ipv6, enabled);
        let _ = EnableWindow(d.cb_prof_doh_mode, enabled);
        let _ = EnableWindow(d.ed_prof_doh_template, enabled);
        let _ = EnableWindow(d.cb_prof_dot_mode, enabled);
        let _ = EnableWindow(d.ed_prof_dot_host, enabled);
    }
}

fn emit(d: &DashboardInternals, cmd: GuiCommand) {
    d.commands.push(cmd);
    // SAFETY: Posts wake-up message to the main message-only window on this thread.
    unsafe {
        let _ = windows::Win32::UI::WindowsAndMessaging::PostMessageW(
            Some(d.notify_hwnd),
            WM_GUI_COMMAND,
            WPARAM(0),
            LPARAM(0),
        );
    }
}

// ---------------------------------------------------------------------------
// Window Procedure & Message Handlers
// ---------------------------------------------------------------------------

unsafe extern "system" fn dashboard_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_ERASEBKGND => LRESULT(1), // All painting is double-buffered in WM_PAINT.
        WM_PAINT => {
            DASHBOARD_CELL.with(|slot| {
                if let Ok(guard) = slot.try_borrow()
                    && let Some(d) = guard.as_ref()
                {
                    paint_window_double_buffered(hwnd, d);
                }
            });
            LRESULT(0)
        }
        WM_DRAWITEM => {
            let dis_ptr = lparam.0 as *const DRAWITEMSTRUCT;
            if !dis_ptr.is_null() {
                // SAFETY: `WM_DRAWITEM` guarantees `lparam` points to a valid `DRAWITEMSTRUCT`.
                let dis = unsafe { &*dis_ptr };
                DASHBOARD_CELL.with(|slot| {
                    if let Ok(guard) = slot.try_borrow()
                        && let Some(d) = guard.as_ref()
                    {
                        draw_owner_button(dis, d);
                    }
                });
                return LRESULT(1);
            }
            LRESULT(0)
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
            let mut brush_val = 0isize;
            DASHBOARD_CELL.with(|slot| {
                if let Ok(guard) = slot.try_borrow()
                    && let Some(d) = guard.as_ref()
                {
                    // SAFETY: `wparam` carries the control's `HDC`.
                    let hdc = HDC(wparam.0 as *mut std::ffi::c_void);
                    unsafe {
                        SetBkMode(hdc, TRANSPARENT);
                        SetTextColor(hdc, COLOR_TEXT_MAIN);
                    }
                    brush_val = d.white_brush.0 as isize;
                }
            });
            LRESULT(brush_val)
        }
        WM_LBUTTONDOWN => {
            let x = (lparam.0 & 0xFFFF) as i16 as i32;
            let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
            DASHBOARD_CELL.with(|slot| {
                if let Ok(mut guard) = slot.try_borrow_mut()
                    && let Some(d) = guard.as_mut()
                {
                    handle_table_click(d, x, y);
                }
            });
            LRESULT(0)
        }
        WM_MOUSEWHEEL => {
            let delta = ((wparam.0 >> 16) & 0xFFFF) as i16;
            DASHBOARD_CELL.with(|slot| {
                if let Ok(mut guard) = slot.try_borrow_mut()
                    && let Some(d) = guard.as_mut()
                {
                    handle_mouse_wheel(d, delta);
                }
            });
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = wparam.0 & 0xFFFF;
            let notify_code = ((wparam.0 >> 16) & 0xFFFF) as u32;
            DASHBOARD_CELL.with(|slot| {
                if let Ok(mut guard) = slot.try_borrow_mut()
                    && let Some(d) = guard.as_mut()
                {
                    handle_command(d, id, notify_code);
                }
            });
            LRESULT(0)
        }
        WM_CLOSE => {
            // Hide back to the system tray instead of terminating background monitoring.
            // SAFETY: Standard Win32 hide operation.
            unsafe {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
            LRESULT(0)
        }
        // SAFETY: Delegates unhandled messages to default window procedure.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn handle_table_click(d: &mut DashboardInternals, x: i32, y: i32) {
    let dpi = d.dpi;
    match d.tab_index {
        0 => {
            let left = scale(24, dpi);
            let right = scale(712, dpi);
            let top = scale(340, dpi);
            let row_h = scale(44, dpi);
            let max_bottom = top + row_h * 5;
            if x >= left && x <= right && y >= top && y < max_bottom {
                let rel = ((y - top) / row_h) as usize;
                let idx = d.adapters_scroll.saturating_add(rel);
                if idx < d.visible_adapter_guids.len() {
                    d.selected_adapter_idx = idx;
                    // SAFETY: Schedules repaint for updated selection and KPI cards.
                    unsafe {
                        let _ = InvalidateRect(Some(d.hwnd), None, false);
                    }
                }
            }
        }
        1 => {
            let left = scale(24, dpi);
            let right = scale(634, dpi);
            let top = scale(261, dpi);
            let row_h = scale(49, dpi);
            let max_bottom = top + row_h * 7;
            if x >= left && x <= right && y >= top && y < max_bottom {
                let rel = ((y - top) / row_h) as usize;
                let filtered = filtered_profile_indices(d);
                let pos = d.profiles_scroll.saturating_add(rel);
                let Some(&idx) = filtered.get(pos) else {
                    return;
                };
                if d.mix_mode {
                    let Some(clicked) = d.cached_profiles.get(idx).cloned() else {
                        return;
                    };
                    if matches!(clicked.config, DnsConfig::Dhcp) {
                        d.prof_feedback =
                            "DHCP cannot be mixed — pick a static DNS provider.".to_owned();
                        d.prof_feedback_is_error = true;
                        invalidate_all(d.hwnd);
                        return;
                    }
                    match (d.mix_primary_key.clone(), d.mix_alternate_key.clone()) {
                        (None, _) | (Some(_), Some(_)) => {
                            d.mix_primary_key = Some(clicked.key.clone());
                            d.mix_alternate_key = None;
                            d.selected_profile_idx = Some(idx);
                            load_selected_profile_into_form(d);
                            d.prof_feedback = format!(
                                "#1 selected: {}. Click another provider for #2.",
                                clicked.key
                            );
                            d.prof_feedback_is_error = false;
                        }
                        (Some(first_key), None) if first_key == clicked.key => {
                            d.prof_feedback =
                                "Already picked as #1 — click a different provider for #2."
                                    .to_owned();
                            d.prof_feedback_is_error = false;
                        }
                        (Some(first_key), None) => {
                            d.mix_alternate_key = Some(clicked.key.clone());
                            populate_mixed_into_editor(d, &first_key, &clicked.key);
                        }
                    }
                } else {
                    d.selected_profile_idx = Some(idx);
                    load_selected_profile_into_form(d);
                }
                invalidate_all(d.hwnd);
            }
        }
        _ => {}
    }
}

fn handle_mouse_wheel(d: &mut DashboardInternals, delta: i16) {
    let step_down = delta < 0;
    match d.tab_index {
        0 => {
            let max_scroll = d.visible_adapter_guids.len().saturating_sub(5);
            if step_down {
                d.adapters_scroll = (d.adapters_scroll + 1).min(max_scroll);
            } else {
                d.adapters_scroll = d.adapters_scroll.saturating_sub(1);
            }
            // SAFETY: Repaint scrolled adapter rows.
            unsafe {
                let _ = InvalidateRect(Some(d.hwnd), None, false);
            }
        }
        1 => {
            let total = filtered_profile_indices(d).len();
            let max_scroll = total.saturating_sub(7);
            if step_down {
                d.profiles_scroll = (d.profiles_scroll + 1).min(max_scroll);
            } else {
                d.profiles_scroll = d.profiles_scroll.saturating_sub(1);
            }
            // SAFETY: Repaint scrolled profile rows.
            unsafe {
                let _ = InvalidateRect(Some(d.hwnd), None, false);
            }
        }
        _ => {}
    }
}

fn handle_command(d: &mut DashboardInternals, id: usize, notify_code: u32) {
    match id {
        ID_TAB_ADAPTERS => switch_tab(d, 0),
        ID_TAB_PROFILES => switch_tab(d, 1),
        ID_TAB_ICS => switch_tab(d, 2),
        ID_TAB_SETTINGS => switch_tab(d, 3),

        ID_BTN_HDR_REFRESH | ID_BTN_ADAPTER_REFRESH => emit(d, GuiCommand::Refresh),
        ID_BTN_HDR_FLUSH => emit(d, GuiCommand::FlushDns),
        ID_BTN_HDR_RESTORE | ID_BTN_SET_RESTORE => emit(d, GuiCommand::RestoreSnapshot),
        ID_BTN_SET_RESTORE_INIT => emit(d, GuiCommand::RestoreInitialSnapshot),

        ID_CHK_LOOPBACK => {
            d.show_loopback = !d.show_loopback;
            let prev = d.visible_adapter_guids.get(d.selected_adapter_idx).cloned();
            rebuild_visible_adapters(d, prev.as_deref());
            // SAFETY: Repaints checkbox and adapter rows.
            unsafe {
                let _ = InvalidateRect(Some(d.hwnd), None, false);
            }
        }
        ID_CB_ADAPTER_PROFILE if notify_code == CBN_SELCHANGE => {
            // SAFETY: Repaints profile preview card inside Tab 0.
            unsafe {
                let _ = InvalidateRect(Some(d.hwnd), None, false);
            }
        }
        ID_BTN_ADAPTER_APPLY => {
            let Some(guid) = d.visible_adapter_guids.get(d.selected_adapter_idx).cloned() else {
                d.footer_status = "Select a network adapter first.".to_owned();
                invalidate_all(d.hwnd);
                return;
            };
            let Some(prof_idx) = get_combo_sel(d.cb_adapter_profile) else {
                d.footer_status = "Select a DNS profile first.".to_owned();
                invalidate_all(d.hwnd);
                return;
            };
            let Some(profile) = d.profile_keys.get(prof_idx).cloned() else {
                return;
            };
            emit(d, GuiCommand::ApplyDns { guid, profile });
        }
        ID_BTN_ADAPTER_RESET => {
            let Some(guid) = d.visible_adapter_guids.get(d.selected_adapter_idx).cloned() else {
                d.footer_status = "Select a network adapter first.".to_owned();
                invalidate_all(d.hwnd);
                return;
            };
            emit(d, GuiCommand::ResetAdapter { guid });
        }

        ID_CB_PROF_MODE if notify_code == CBN_SELCHANGE => {
            let is_static = get_combo_sel(d.cb_prof_mode).unwrap_or(0) == 0;
            set_ip_fields_enabled(d, is_static);
        }
        ID_BTN_PRESET_ADGUARD => fill_preset(
            d,
            "adguard",
            "AdGuard DNS (Ad-Blocker)",
            "94.140.14.14, 94.140.15.15",
            "2a10:50c0::ad1:ff, 2a10:50c0::ad2:ff",
            "https://dns.adguard-dns.com/dns-query",
            "dns.adguard-dns.com",
        ),
        ID_BTN_PRESET_ADGUARD_FAM => fill_preset(
            d,
            "adguard-family",
            "AdGuard Family Protection",
            "94.140.14.15, 94.140.15.16",
            "2a10:50c0::bad1:ff, 2a10:50c0::bad2:ff",
            "https://family.adguard-dns.com/dns-query",
            "family.adguard-dns.com",
        ),
        ID_BTN_PRESET_CLOUDFLARE => fill_preset(
            d,
            "cloudflare",
            "Cloudflare (1.1.1.1)",
            "1.1.1.1, 1.0.0.1",
            "2606:4700:4700::1111, 2606:4700:4700::1001",
            "https://cloudflare-dns.com/dns-query",
            "one.one.one.one",
        ),
        ID_BTN_PRESET_QUAD9 => fill_preset(
            d,
            "quad9",
            "Quad9 Filtered (9.9.9.9)",
            "9.9.9.9, 149.112.112.112",
            "2620:fe::fe, 2620:fe::9",
            "https://dns.quad9.net/dns-query",
            "dns.quad9.net",
        ),
        ID_BTN_PRESET_GOOGLE => fill_preset(
            d,
            "google",
            "Google Public DNS (8.8.8.8)",
            "8.8.8.8, 8.8.4.4",
            "2001:4860:4860::8888, 2001:4860:4860::8844",
            "https://dns.google/dns-query",
            "dns.google",
        ),
        ID_BTN_PROF_MIX => {
            d.mix_mode = !d.mix_mode;
            d.mix_primary_key = None;
            d.mix_alternate_key = None;
            d.prof_feedback = if d.mix_mode {
                "Mix mode on: click provider #1 (primary), then #2 (alternate).".to_owned()
            } else {
                "Mix mode off. Click any profile to edit.".to_owned()
            };
            d.prof_feedback_is_error = false;
            invalidate_tab1_buttons(d);
            invalidate_all(d.hwnd);
        }
        ID_BTN_PROF_SWAP => {
            if d.mix_mode
                && let (Some(p1), Some(p2)) =
                    (d.mix_primary_key.clone(), d.mix_alternate_key.clone())
            {
                d.mix_primary_key = Some(p2.clone());
                d.mix_alternate_key = Some(p1.clone());
                populate_mixed_into_editor(d, &p2, &p1);
                d.prof_feedback = format!("Swapped #1 and #2: #1 {p2} + #2 {p1}.");
                d.prof_feedback_is_error = false;
            } else {
                let v4 = get_text(d.ed_prof_ipv4);
                let v6 = get_text(d.ed_prof_ipv6);
                let (sw4, sw6) = swap_primary_alternate(&v4, &v6);
                if sw4 == v4.trim() && sw6 == v6.trim() {
                    d.prof_feedback =
                        "Add at least two DNS servers to swap primary/alternate.".to_owned();
                    d.prof_feedback_is_error = true;
                } else {
                    set_text(d.ed_prof_ipv4, &sw4);
                    set_text(d.ed_prof_ipv6, &sw6);
                    d.prof_feedback =
                        "Swapped primary and alternate servers in the editor.".to_owned();
                    d.prof_feedback_is_error = false;
                }
            }
            invalidate_all(d.hwnd);
        }
        ID_BTN_CAT_ALL | ID_BTN_CAT_ADBLOCK | ID_BTN_CAT_FAMILY | ID_BTN_CAT_ENCRYPTED
        | ID_BTN_CAT_CUSTOM => {
            d.active_category = match id {
                ID_BTN_CAT_ADBLOCK => "Ad-Block",
                ID_BTN_CAT_FAMILY => "Family",
                ID_BTN_CAT_ENCRYPTED => "Encrypted",
                ID_BTN_CAT_CUSTOM => "Custom",
                _ => "All",
            }
            .to_owned();
            d.profiles_scroll = 0;
            invalidate_tab1_buttons(d);
            invalidate_all(d.hwnd);
        }
        ID_BTN_SORT_PING => {
            d.sort_by_ping = !d.sort_by_ping;
            d.profiles_scroll = 0;
            set_text(
                d.btn_sort_ping,
                if d.sort_by_ping { "PING ↑" } else { "PING" },
            );
            invalidate_tab1_buttons(d);
            invalidate_all(d.hwnd);
        }
        ID_BTN_PROF_NEW => {
            d.selected_profile_idx = None;
            set_text(d.ed_prof_key, "");
            set_text(d.ed_prof_name, "");
            set_combo_sel(d.cb_prof_mode, 0);
            set_text(d.ed_prof_ipv4, "");
            set_text(d.ed_prof_ipv6, "");
            set_combo_sel(d.cb_prof_doh_mode, 0);
            set_text(d.ed_prof_doh_template, "");
            set_combo_sel(d.cb_prof_dot_mode, 0);
            set_text(d.ed_prof_dot_host, "");
            set_ip_fields_enabled(d, true);
            d.prof_feedback =
                "Enter a profile key, servers, and optional DoH URL / DoT host.".to_owned();
            d.prof_feedback_is_error = false;
            invalidate_all(d.hwnd);
        }
        ID_BTN_PROF_SAVE => {
            let key = get_text(d.ed_prof_key);
            let display_name = get_text(d.ed_prof_name);
            let mode = if get_combo_sel(d.cb_prof_mode).unwrap_or(0) == 1 {
                "dhcp"
            } else {
                "static"
            };
            let ipv4 = get_text(d.ed_prof_ipv4);
            let ipv6 = get_text(d.ed_prof_ipv6);
            let doh_mode = if mode == "dhcp" {
                DohMode::Off
            } else {
                combo_index_to_doh_mode(get_combo_sel(d.cb_prof_doh_mode))
            };
            let doh_template = if mode == "dhcp" {
                String::new()
            } else {
                get_text(d.ed_prof_doh_template)
            };
            let dot_mode = if mode == "dhcp" {
                DotMode::Off
            } else {
                combo_index_to_dot_mode(get_combo_sel(d.cb_prof_dot_mode))
            };
            let dot_host = if mode == "dhcp" {
                String::new()
            } else {
                get_text(d.ed_prof_dot_host)
            };
            if let Err(err) = validate_profile_inputs(
                &key,
                mode,
                &ipv4,
                &ipv6,
                doh_mode,
                &doh_template,
                dot_mode,
                &dot_host,
            ) {
                d.prof_feedback = err;
                d.prof_feedback_is_error = true;
                invalidate_all(d.hwnd);
                return;
            }
            emit(
                d,
                GuiCommand::SaveProfile {
                    key,
                    display_name,
                    mode: mode.to_owned(),
                    ipv4,
                    ipv6,
                    doh_mode,
                    doh_template,
                    dot_mode,
                    dot_host,
                },
            );
        }
        ID_BTN_PROF_TEST => {
            let key = d
                .selected_profile_idx
                .and_then(|i| d.cached_profiles.get(i))
                .map(|p| p.key.clone())
                .unwrap_or_else(|| get_text(d.ed_prof_key));
            if key.trim().is_empty() {
                d.prof_feedback = "Select a DNS profile to test latency.".to_owned();
                d.prof_feedback_is_error = true;
                invalidate_all(d.hwnd);
                return;
            }
            emit(
                d,
                GuiCommand::TestProfileLatency {
                    key: key.trim().to_ascii_lowercase(),
                },
            );
        }
        ID_BTN_PROF_TEST_ALL => emit(d, GuiCommand::TestAllLatencies),
        ID_BTN_PROF_DELETE => {
            let key = d
                .selected_profile_idx
                .and_then(|i| d.cached_profiles.get(i))
                .map(|p| p.key.clone())
                .unwrap_or_else(|| get_text(d.ed_prof_key));
            if key.trim().is_empty() {
                d.prof_feedback = "Select a DNS profile to delete.".to_owned();
                d.prof_feedback_is_error = true;
                invalidate_all(d.hwnd);
                return;
            }
            if confirm_box(
                d.hwnd,
                "Delete DNS Profile",
                &format!(
                    "Delete profile `{}` from config.toml?\n\nThis cannot be undone.",
                    key.trim()
                ),
            ) {
                emit(d, GuiCommand::DeleteProfile { key });
            }
        }
        ID_BTN_PROF_APPLY => {
            let key = get_text(d.ed_prof_key);
            let display_name = get_text(d.ed_prof_name);
            let mode = if get_combo_sel(d.cb_prof_mode).unwrap_or(0) == 1 {
                "dhcp"
            } else {
                "static"
            };
            let ipv4 = get_text(d.ed_prof_ipv4);
            let ipv6 = get_text(d.ed_prof_ipv6);
            let doh_mode = if mode == "dhcp" {
                DohMode::Off
            } else {
                combo_index_to_doh_mode(get_combo_sel(d.cb_prof_doh_mode))
            };
            let doh_template = if mode == "dhcp" {
                String::new()
            } else {
                get_text(d.ed_prof_doh_template)
            };
            let dot_mode = if mode == "dhcp" {
                DotMode::Off
            } else {
                combo_index_to_dot_mode(get_combo_sel(d.cb_prof_dot_mode))
            };
            let dot_host = if mode == "dhcp" {
                String::new()
            } else {
                get_text(d.ed_prof_dot_host)
            };
            if let Err(err) = validate_profile_inputs(
                &key,
                mode,
                &ipv4,
                &ipv6,
                doh_mode,
                &doh_template,
                dot_mode,
                &dot_host,
            ) {
                d.prof_feedback = err;
                d.prof_feedback_is_error = true;
                invalidate_all(d.hwnd);
                return;
            }
            let target_guid = selected_adapter(d)
                .map(|a| a.id.guid.clone())
                .or_else(|| select_primary_adapter(&d.cached_adapters).map(|a| a.id.guid.clone()));
            let Some(target_guid) = target_guid else {
                d.prof_feedback =
                    "No network adapter selected — switch to Network Adapters first.".to_owned();
                d.prof_feedback_is_error = true;
                invalidate_all(d.hwnd);
                return;
            };
            emit(
                d,
                GuiCommand::SaveAndApplyProfile {
                    key,
                    display_name,
                    mode: mode.to_owned(),
                    ipv4,
                    ipv6,
                    doh_mode,
                    doh_template,
                    dot_mode,
                    dot_host,
                    target_guid,
                },
            );
        }

        ID_BTN_ICS_ENABLE => {
            let pub_guid = get_combo_sel(d.cb_ics_public)
                .and_then(|i| d.ics_adapter_guids.get(i))
                .cloned();
            let priv_guid = get_combo_sel(d.cb_ics_private)
                .and_then(|i| d.ics_adapter_guids.get(i))
                .cloned();
            match (pub_guid, priv_guid) {
                (Some(p), Some(q)) if p != q => emit(
                    d,
                    GuiCommand::EnableIcs {
                        public_guid: p,
                        private_guid: q,
                    },
                ),
                (Some(_), Some(_)) => {
                    d.footer_status =
                        "Public and private ICS adapters must be different.".to_owned();
                    invalidate_all(d.hwnd);
                }
                _ => {
                    d.footer_status = "At least two adapters are required for ICS.".to_owned();
                    invalidate_all(d.hwnd);
                }
            }
        }
        ID_BTN_ICS_DISABLE => emit(d, GuiCommand::DisableIcs),

        ID_BTN_SET_OPEN_CFG => emit(d, GuiCommand::OpenConfig),
        ID_BTN_SET_OPEN_LOGS => emit(d, GuiCommand::OpenLogs),
        ID_BTN_SET_SHORTCUT => emit(d, GuiCommand::CreateDesktopShortcut),
        ID_BTN_SET_CHECK_UPDATE => emit(d, GuiCommand::CheckForUpdates),
        ID_BTN_HDR_UPDATE | ID_BTN_SET_INSTALL_UPDATE => {
            if let UpdateUiState::Available(release) = d.update_state.clone() {
                emit(d, GuiCommand::InstallUpdate { release });
            }
        }
        ID_CHK_NOTIFY_DROP => {
            d.notify_drop = !d.notify_drop;
            invalidate_all(d.hwnd);
        }
        ID_CHK_NOTIFY_UP => {
            d.notify_up = !d.notify_up;
            invalidate_all(d.hwnd);
        }
        ID_CHK_CONFIRM_UPLINK => {
            d.confirm_uplink = !d.confirm_uplink;
            invalidate_all(d.hwnd);
        }
        ID_BTN_SET_SAVE => {
            let revert_secs = get_text(d.ed_revert_secs)
                .trim()
                .parse::<u64>()
                .unwrap_or(15);
            let restart_wait_ms = get_text(d.ed_restart_wait_ms)
                .trim()
                .parse::<u64>()
                .unwrap_or(800);
            let debounce_ms = get_text(d.ed_debounce_ms)
                .trim()
                .parse::<u64>()
                .unwrap_or(350);
            emit(
                d,
                GuiCommand::SaveSettings {
                    notify_drop: d.notify_drop,
                    notify_up: d.notify_up,
                    confirm_uplink: d.confirm_uplink,
                    revert_secs,
                    restart_wait_ms,
                    debounce_ms,
                },
            );
        }
        _ => {}
    }
}

fn invalidate_all(hwnd: HWND) {
    // SAFETY: Triggers full double-buffered repaint without erasing background.
    unsafe {
        let _ = InvalidateRect(Some(hwnd), None, false);
    }
}

// ---------------------------------------------------------------------------
// Owner-Drawn Modern Controls (`WM_DRAWITEM`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum BtnStyle {
    HeaderDark,
    HeaderTeal,
    Tab { active: bool },
    PrimaryTeal,
    Secondary,
    Destructive,
    PresetChip,
    FilterChip { active: bool },
    HeaderSort { active: bool },
    UtilityRow,
    Checkbox { checked: bool },
    Toggle { checked: bool },
}

fn draw_owner_button(dis: &DRAWITEMSTRUCT, d: &DashboardInternals) {
    let id = dis.CtlID as usize;
    let is_pressed = dis.itemState.0 & ODS_SELECTED.0 != 0;
    let is_disabled = dis.itemState.0 & ODS_DISABLED.0 != 0;
    let is_focused = dis.itemState.0 & ODS_FOCUS.0 != 0;
    let update_visible = matches!(d.update_state, UpdateUiState::Available(_));
    let style = match id {
        ID_BTN_HDR_REFRESH | ID_BTN_HDR_FLUSH => BtnStyle::HeaderDark,
        ID_BTN_HDR_RESTORE => {
            if update_visible {
                BtnStyle::HeaderDark
            } else {
                BtnStyle::HeaderTeal
            }
        }
        ID_BTN_HDR_UPDATE => BtnStyle::HeaderTeal,
        ID_TAB_ADAPTERS => BtnStyle::Tab {
            active: d.tab_index == 0,
        },
        ID_TAB_PROFILES => BtnStyle::Tab {
            active: d.tab_index == 1,
        },
        ID_TAB_ICS => BtnStyle::Tab {
            active: d.tab_index == 2,
        },
        ID_TAB_SETTINGS => BtnStyle::Tab {
            active: d.tab_index == 3,
        },
        ID_BTN_ADAPTER_APPLY
        | ID_BTN_PROF_APPLY
        | ID_BTN_ICS_ENABLE
        | ID_BTN_SET_RESTORE
        | ID_BTN_SET_INSTALL_UPDATE
        | ID_BTN_SET_SAVE => BtnStyle::PrimaryTeal,
        ID_BTN_PROF_DELETE => BtnStyle::Destructive,
        ID_BTN_PROF_MIX => BtnStyle::FilterChip { active: d.mix_mode },
        ID_BTN_CAT_ALL => BtnStyle::FilterChip {
            active: d.active_category == "All",
        },
        ID_BTN_CAT_ADBLOCK => BtnStyle::FilterChip {
            active: d.active_category == "Ad-Block",
        },
        ID_BTN_CAT_FAMILY => BtnStyle::FilterChip {
            active: d.active_category == "Family",
        },
        ID_BTN_CAT_ENCRYPTED => BtnStyle::FilterChip {
            active: d.active_category == "Encrypted",
        },
        ID_BTN_CAT_CUSTOM => BtnStyle::FilterChip {
            active: d.active_category == "Custom",
        },
        ID_BTN_SORT_PING => BtnStyle::HeaderSort {
            active: d.sort_by_ping,
        },
        ID_BTN_PRESET_ADGUARD
        | ID_BTN_PRESET_ADGUARD_FAM
        | ID_BTN_PRESET_CLOUDFLARE
        | ID_BTN_PRESET_QUAD9
        | ID_BTN_PRESET_GOOGLE => BtnStyle::PresetChip,
        ID_BTN_SET_OPEN_CFG | ID_BTN_SET_OPEN_LOGS | ID_BTN_SET_SHORTCUT => BtnStyle::UtilityRow,
        ID_CHK_LOOPBACK => BtnStyle::Checkbox {
            checked: d.show_loopback,
        },
        ID_CHK_NOTIFY_DROP => BtnStyle::Toggle {
            checked: d.notify_drop,
        },
        ID_CHK_NOTIFY_UP => BtnStyle::Toggle {
            checked: d.notify_up,
        },
        ID_CHK_CONFIRM_UPLINK => BtnStyle::Toggle {
            checked: d.confirm_uplink,
        },
        _ => BtnStyle::Secondary,
    };

    let hdc = dis.hDC;
    let rc = dis.rcItem;
    let dpi = d.dpi;
    let label = get_text(dis.hwndItem);

    // Paint clean parent background underneath rounded corners so no dark edges bleed through.
    let parent_bg = match style {
        BtnStyle::HeaderDark | BtnStyle::HeaderTeal => COLOR_CMD_BAR_END,
        BtnStyle::Tab { .. } => COLOR_CARD_BG,
        BtnStyle::Toggle { .. } | BtnStyle::HeaderSort { .. } => COLOR_INSET_BG,
        BtnStyle::PrimaryTeal
        | BtnStyle::Secondary
        | BtnStyle::Destructive
        | BtnStyle::PresetChip
        | BtnStyle::FilterChip { .. }
        | BtnStyle::UtilityRow
        | BtnStyle::Checkbox { .. } => COLOR_CARD_BG,
    };
    if id == ID_BTN_PROF_TEST_ALL
        || matches!(
            id,
            ID_BTN_CAT_ALL
                | ID_BTN_CAT_ADBLOCK
                | ID_BTN_CAT_FAMILY
                | ID_BTN_CAT_ENCRYPTED
                | ID_BTN_CAT_CUSTOM
                | ID_BTN_SORT_PING
        )
    {
        fill_rect_color(hdc, &rc, COLOR_INSET_BG);
    } else if matches!(style, BtnStyle::HeaderDark | BtnStyle::HeaderTeal) {
        paint_header_gradient_slice(hdc, &rc, d.hwnd, dpi);
    } else {
        fill_rect_color(hdc, &rc, parent_bg);
    }

    match style {
        BtnStyle::Toggle { checked } => {
            let track_color = if checked {
                COLOR_PRIMARY
            } else {
                COLOR_CONTROL_BORDER
            };
            let h = rc.bottom - rc.top;
            draw_round_rect(hdc, &rc, h, track_color, track_color, 1);
            let knob_pad = scale(3, dpi);
            let knob_d = (h - knob_pad * 2).max(12);
            let knob_left = if checked {
                rc.right - knob_pad - knob_d
            } else {
                rc.left + knob_pad
            };
            let knob_rc = RECT {
                left: knob_left,
                top: rc.top + knob_pad,
                right: knob_left + knob_d,
                bottom: rc.top + knob_pad + knob_d,
            };
            draw_circle(hdc, &knob_rc, COLOR_CARD_BG, COLOR_BORDER);
            if is_focused {
                draw_focus_ring(hdc, &rc, h, COLOR_PRIMARY);
            }
            return;
        }
        BtnStyle::Checkbox { checked } => {
            let box_sz = scale(16, dpi);
            let cy = (rc.top + rc.bottom) / 2;
            let box_rc = RECT {
                left: rc.left + scale(2, dpi),
                top: cy - box_sz / 2,
                right: rc.left + scale(2, dpi) + box_sz,
                bottom: cy + box_sz / 2,
            };
            let (fill, border) = if checked {
                (COLOR_PRIMARY, COLOR_PRIMARY)
            } else {
                (COLOR_CARD_BG, COLOR_CONTROL_BORDER)
            };
            draw_round_rect(hdc, &box_rc, scale(4, dpi), fill, border, 1);
            if checked {
                draw_check_glyph(hdc, &box_rc, COLOR_CARD_BG, dpi);
            }
            let mut text_rc = RECT {
                left: box_rc.right + scale(7, dpi),
                top: rc.top,
                right: rc.right,
                bottom: rc.bottom,
            };
            draw_text_styled(
                hdc,
                &label,
                &mut text_rc,
                d.fonts.small,
                COLOR_TEXT_MUTED,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
            if is_focused {
                draw_focus_ring(hdc, &rc, scale(6, dpi), COLOR_PRIMARY);
            }
            return;
        }
        _ => {}
    }

    let (fill, border, text_color, radius, font, align) = match style {
        BtnStyle::HeaderDark => (
            if is_pressed {
                rgb(51, 65, 85)
            } else {
                rgb(30, 41, 59)
            },
            rgb(100, 116, 139),
            COLOR_CMD_TEXT,
            scale(8, dpi),
            d.fonts.body_semi,
            DT_CENTER,
        ),
        BtnStyle::HeaderTeal => (
            if is_pressed {
                COLOR_PRIMARY
            } else {
                COLOR_PRIMARY_HOVER
            },
            if is_pressed {
                COLOR_PRIMARY
            } else {
                COLOR_PRIMARY_HOVER
            },
            COLOR_CARD_BG,
            scale(8, dpi),
            d.fonts.body_semi,
            DT_CENTER,
        ),
        BtnStyle::Tab { active } => (
            if active {
                COLOR_PRIMARY_SOFT
            } else if is_pressed {
                COLOR_INSET_BG
            } else {
                COLOR_CARD_BG
            },
            if active {
                COLOR_PRIMARY_SOFT
            } else {
                COLOR_CARD_BG
            },
            if active {
                COLOR_PRIMARY
            } else {
                COLOR_TEXT_MUTED
            },
            scale(8, dpi),
            d.fonts.body_semi,
            DT_CENTER,
        ),
        BtnStyle::PrimaryTeal => {
            if is_disabled {
                (
                    COLOR_NEUTRAL_BG,
                    COLOR_BORDER,
                    COLOR_TEXT_OUTLINE,
                    scale(8, dpi),
                    d.fonts.body_semi,
                    DT_CENTER,
                )
            } else {
                (
                    if is_pressed {
                        COLOR_PRIMARY_HOVER
                    } else {
                        COLOR_PRIMARY
                    },
                    if is_pressed {
                        COLOR_PRIMARY_HOVER
                    } else {
                        COLOR_PRIMARY
                    },
                    COLOR_CARD_BG,
                    scale(8, dpi),
                    d.fonts.body_semi,
                    DT_CENTER,
                )
            }
        }
        BtnStyle::Secondary => {
            if is_disabled {
                (
                    COLOR_INSET_BG,
                    COLOR_BORDER,
                    COLOR_TEXT_OUTLINE,
                    scale(8, dpi),
                    d.fonts.body_semi,
                    DT_CENTER,
                )
            } else {
                (
                    if is_pressed {
                        COLOR_NEUTRAL_BG
                    } else {
                        COLOR_CARD_BG
                    },
                    COLOR_CONTROL_BORDER,
                    COLOR_TEXT_MAIN,
                    scale(8, dpi),
                    d.fonts.body_semi,
                    DT_CENTER,
                )
            }
        }
        BtnStyle::Destructive => (
            if is_pressed {
                COLOR_ERROR
            } else {
                COLOR_ERROR_BG
            },
            COLOR_ERROR,
            if is_pressed {
                COLOR_CARD_BG
            } else {
                COLOR_ERROR_TEXT
            },
            scale(8, dpi),
            d.fonts.body_semi,
            DT_CENTER,
        ),
        BtnStyle::PresetChip => (
            if is_pressed {
                COLOR_PRIMARY_SOFT
            } else {
                COLOR_INSET_BG
            },
            if is_pressed {
                COLOR_PRIMARY
            } else {
                COLOR_CONTROL_BORDER
            },
            COLOR_TEXT_MAIN,
            rc.bottom - rc.top,
            d.fonts.small,
            DT_CENTER,
        ),
        BtnStyle::FilterChip { active } => (
            if active {
                COLOR_PRIMARY_SOFT
            } else if is_pressed {
                COLOR_NEUTRAL_BG
            } else {
                COLOR_CARD_BG
            },
            if active {
                COLOR_PRIMARY
            } else {
                COLOR_CONTROL_BORDER
            },
            if active {
                COLOR_PRIMARY
            } else {
                COLOR_TEXT_MAIN
            },
            rc.bottom - rc.top,
            d.fonts.small_bold,
            DT_CENTER,
        ),
        BtnStyle::HeaderSort { active } => (
            if active {
                COLOR_PRIMARY_SOFT
            } else if is_pressed {
                COLOR_NEUTRAL_BG
            } else {
                COLOR_INSET_BG
            },
            if active {
                COLOR_PRIMARY
            } else {
                COLOR_INSET_BG
            },
            if active {
                COLOR_PRIMARY
            } else {
                COLOR_TEXT_OUTLINE
            },
            scale(6, dpi),
            d.fonts.small_bold,
            DT_CENTER,
        ),
        BtnStyle::UtilityRow => (
            if is_pressed {
                COLOR_NEUTRAL_BG
            } else {
                COLOR_INSET_BG
            },
            COLOR_CONTROL_BORDER,
            COLOR_TEXT_MAIN,
            scale(8, dpi),
            d.fonts.body_semi,
            DT_LEFT,
        ),
        BtnStyle::Checkbox { .. } | BtnStyle::Toggle { .. } => return,
    };

    draw_round_rect(hdc, &rc, radius, fill, border, 1);

    if matches!(style, BtnStyle::Tab { active: true }) {
        let accent = RECT {
            left: rc.left + scale(12, dpi),
            top: rc.bottom - scale(3, dpi),
            right: rc.right - scale(12, dpi),
            bottom: rc.bottom,
        };
        fill_rect_color(hdc, &accent, COLOR_PRIMARY);
    }

    if matches!(style, BtnStyle::UtilityRow) {
        let mut text_rc = RECT {
            left: rc.left + scale(16, dpi),
            top: rc.top,
            right: rc.right - scale(36, dpi),
            bottom: rc.bottom,
        };
        draw_text_styled(
            hdc,
            &label,
            &mut text_rc,
            font,
            text_color,
            align | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
        let mut arrow_rc = RECT {
            left: rc.right - scale(30, dpi),
            top: rc.top,
            right: rc.right - scale(12, dpi),
            bottom: rc.bottom,
        };
        draw_text_styled(
            hdc,
            "›",
            &mut arrow_rc,
            d.fonts.title,
            COLOR_TEXT_OUTLINE,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
    } else {
        let mut text_rc = rc;
        draw_text_styled(
            hdc,
            &label,
            &mut text_rc,
            font,
            text_color,
            align | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
        );
    }

    if is_focused && !is_disabled {
        let focus_col = match style {
            BtnStyle::HeaderDark | BtnStyle::HeaderTeal => COLOR_CMD_FOCUS,
            BtnStyle::Destructive => COLOR_ERROR,
            _ => COLOR_PRIMARY,
        };
        draw_focus_ring(hdc, &rc, radius, focus_col);
    }
}

fn paint_header_gradient_slice(hdc: HDC, rc: &RECT, parent: HWND, dpi: u32) {
    let mut client = RECT::default();
    // SAFETY: Queries parent width for consistent gradient interpolation across header buttons.
    let _ = unsafe { GetClientRect(parent, &mut client) };
    let w = client.right.max(1);
    let steps = 4;
    let slice_w = ((rc.right - rc.left) / steps).max(1);
    for i in 0..steps {
        let l = rc.left + i * slice_w;
        let r = if i == steps - 1 {
            rc.right
        } else {
            (l + slice_w).min(rc.right)
        };
        let t = (l as f32 / w as f32).clamp(0.0, 1.0);
        let col = lerp_color(COLOR_CMD_BAR, COLOR_CMD_BAR_END, t);
        let seg = RECT {
            left: l,
            top: rc.top,
            right: r,
            bottom: rc.bottom,
        };
        fill_rect_color(hdc, &seg, col);
    }
    let _ = dpi;
}

// ---------------------------------------------------------------------------
// Double-Buffered Main Canvas Painting
// ---------------------------------------------------------------------------

fn paint_window_double_buffered(hwnd: HWND, d: &DashboardInternals) {
    let mut ps = PAINTSTRUCT::default();
    // SAFETY: Paired with `EndPaint` at end of function.
    let screen_dc = unsafe { BeginPaint(hwnd, &mut ps) };
    let mut client = RECT::default();
    // SAFETY: Reads client bounds.
    let _ = unsafe { GetClientRect(hwnd, &mut client) };
    let w = (client.right - client.left).max(1);
    let h = (client.bottom - client.top).max(1);

    // SAFETY: Creates offscreen DC & bitmap for flicker-free painting.
    let mem_dc = unsafe { CreateCompatibleDC(Some(screen_dc)) };
    let mem_bmp = unsafe { CreateCompatibleBitmap(screen_dc, w, h) };
    let old_bmp = unsafe { SelectObject(mem_dc, HGDIOBJ(mem_bmp.0)) };

    paint_chrome(mem_dc, d, w, h);
    match d.tab_index {
        0 => paint_tab_adapters(mem_dc, d),
        1 => paint_tab_profiles(mem_dc, d),
        2 => paint_tab_ics(mem_dc, d),
        _ => paint_tab_settings(mem_dc, d),
    }

    // SAFETY: Copies finished frame to screen and releases temporary GDI objects.
    unsafe {
        let _ = BitBlt(screen_dc, 0, 0, w, h, Some(mem_dc), 0, 0, SRCCOPY);
        SelectObject(mem_dc, old_bmp);
        let _ = DeleteObject(HGDIOBJ(mem_bmp.0));
        let _ = DeleteDC(mem_dc);
        let _ = EndPaint(hwnd, &ps);
    }
}

fn paint_chrome(hdc: HDC, d: &DashboardInternals, w: i32, h: i32) {
    let dpi = d.dpi;
    let header_h = scale(76, dpi);
    let nav_bottom = scale(126, dpi);
    let footer_top = scale(668, dpi);

    // Main slate background
    let full = RECT {
        left: 0,
        top: 0,
        right: w,
        bottom: h,
    };
    fill_rect_color(hdc, &full, COLOR_PAGE_BG);

    // Smooth horizontal command header gradient (#0B1120 -> #1E293B)
    let bands = 48;
    for i in 0..bands {
        let l = i * w / bands;
        let r = (i + 1) * w / bands;
        let t = i as f32 / (bands - 1) as f32;
        let band_rc = RECT {
            left: l,
            top: 0,
            right: r,
            bottom: header_h,
        };
        fill_rect_color(
            hdc,
            &band_rc,
            lerp_color(COLOR_CMD_BAR, COLOR_CMD_BAR_END, t),
        );
    }
    fill_rect_color(
        hdc,
        &RECT {
            left: 0,
            top: header_h - 1,
            right: w,
            bottom: header_h,
        },
        COLOR_CMD_BORDER,
    );

    // Teal brand mark (rounded square + minimal hub nodes glyph)
    let logo_rc = RECT {
        left: scale(24, dpi),
        top: scale(18, dpi),
        right: scale(64, dpi),
        bottom: scale(58, dpi),
    };
    draw_round_rect(
        hdc,
        &logo_rc,
        scale(10, dpi),
        COLOR_PRIMARY_HOVER,
        COLOR_PRIMARY_HOVER,
        1,
    );
    let cx = (logo_rc.left + logo_rc.right) / 2;
    let cy = (logo_rc.top + logo_rc.bottom) / 2;
    let arm = scale(9, dpi);
    draw_line(hdc, cx - arm, cy, cx + arm, cy, COLOR_CARD_BG, 2);
    draw_line(hdc, cx, cy - arm, cx, cy + arm, COLOR_CARD_BG, 2);
    let node_r = scale(4, dpi);
    for (nx, ny) in [
        (cx, cy),
        (cx - arm, cy),
        (cx + arm, cy),
        (cx, cy - arm),
        (cx, cy + arm),
    ] {
        let nr = RECT {
            left: nx - node_r,
            top: ny - node_r,
            right: nx + node_r,
            bottom: ny + node_r,
        };
        draw_circle(hdc, &nr, COLOR_CARD_BG, COLOR_PRIMARY_HOVER);
    }

    // Header headline
    let mut title_rc = RECT {
        left: scale(76, dpi),
        top: scale(13, dpi),
        right: scale(206, dpi),
        bottom: scale(40, dpi),
    };
    draw_text_styled(
        hdc,
        "NetToggle RS",
        &mut title_rc,
        d.fonts.headline,
        COLOR_CMD_TEXT,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
    );

    // Privilege badge pill
    let (badge_label, badge_w) = if d.elevated {
        ("Administrator", 104)
    } else {
        ("Standard User • Auto UAC", 172)
    };
    let badge_rc = RECT {
        left: scale(208, dpi),
        top: scale(16, dpi),
        right: scale(208 + badge_w, dpi),
        bottom: scale(38, dpi),
    };
    draw_round_rect(
        hdc,
        &badge_rc,
        scale(22, dpi),
        rgb(30, 41, 59),
        rgb(71, 85, 105),
        1,
    );
    let mut badge_txt = badge_rc;
    draw_text_styled(
        hdc,
        badge_label,
        &mut badge_txt,
        d.fonts.small_bold,
        COLOR_CMD_TEXT,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
    );

    // Status dot + mono telemetry line
    let dot_rc = RECT {
        left: scale(78, dpi),
        top: scale(47, dpi),
        right: scale(86, dpi),
        bottom: scale(55, dpi),
    };
    draw_circle(hdc, &dot_rc, d.banner_color, d.banner_color);

    let sub_right = if matches!(d.update_state, UpdateUiState::Available(_)) {
        572
    } else {
        708
    };
    let mut sub_rc = RECT {
        left: scale(94, dpi),
        top: scale(41, dpi),
        right: scale(sub_right, dpi),
        bottom: scale(62, dpi),
    };
    draw_text_styled(
        hdc,
        &d.banner_subtitle,
        &mut sub_rc,
        d.fonts.mono,
        COLOR_CMD_MUTED,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
    );

    // White navigation tab bar
    fill_rect_color(
        hdc,
        &RECT {
            left: 0,
            top: header_h,
            right: w,
            bottom: nav_bottom,
        },
        COLOR_CARD_BG,
    );
    fill_rect_color(
        hdc,
        &RECT {
            left: 0,
            top: nav_bottom - 1,
            right: w,
            bottom: nav_bottom,
        },
        COLOR_BORDER,
    );

    // White bottom status bar
    fill_rect_color(
        hdc,
        &RECT {
            left: 0,
            top: footer_top,
            right: w,
            bottom: h,
        },
        COLOR_CARD_BG,
    );
    fill_rect_color(
        hdc,
        &RECT {
            left: 0,
            top: footer_top,
            right: w,
            bottom: footer_top + 1,
        },
        COLOR_BORDER,
    );
    let mut foot_l = RECT {
        left: scale(24, dpi),
        top: footer_top + 1,
        right: scale(760, dpi),
        bottom: h,
    };
    draw_text_styled(
        hdc,
        &d.footer_status,
        &mut foot_l,
        d.fonts.small,
        COLOR_TEXT_MUTED,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
    );
    let mut foot_r = RECT {
        left: scale(760, dpi),
        top: footer_top + 1,
        right: w - scale(24, dpi),
        bottom: h,
    };
    draw_text_styled(
        hdc,
        concat!(
            "NetToggle RS v",
            env!("CARGO_PKG_VERSION"),
            " — Network, DNS & ICS Manager"
        ),
        &mut foot_r,
        d.fonts.small,
        COLOR_TEXT_OUTLINE,
        DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
    );
}

// ---------------------------------------------------------------------------
// Tab 0: Network Adapters
// ---------------------------------------------------------------------------

fn paint_tab_adapters(hdc: HDC, d: &DashboardInternals) {
    let dpi = d.dpi;
    let sel = selected_adapter(d);
    let dns_cfg = sel.and_then(|a| find_dns_cfg(&d.cached_dns, &a.id.guid));

    // Top 3 KPI telemetry cards
    for (i, x) in [24, 381, 738].iter().enumerate() {
        let rc = scaled_rect(*x, 144, 341, 90, dpi);
        draw_card(hdc, &rc, dpi);
        let pad_l = rc.left + scale(18, dpi);
        let pad_r = rc.right - scale(18, dpi);
        let inner_w = pad_r - pad_l;

        match i {
            0 => {
                draw_label_caps(
                    hdc,
                    "SELECTED ADAPTER",
                    pad_l,
                    rc.top + scale(14, dpi),
                    pad_r,
                    d,
                );
                let name = sel
                    .map(|a| a.friendly_name.as_str())
                    .unwrap_or("No adapter");
                draw_text_line(
                    hdc,
                    name,
                    pad_l,
                    rc.top + scale(32, dpi),
                    inner_w - scale(72, dpi),
                    scale(24, dpi),
                    d.fonts.headline,
                    COLOR_TEXT_MAIN,
                );
                let meta = sel
                    .map(|a| {
                        let spd = format_link_speed(a.link_speed_bps());
                        if a.has_default_route {
                            format!("{spd} • Primary Uplink")
                        } else {
                            spd
                        }
                    })
                    .unwrap_or_else(|| "—".to_owned());
                draw_text_line(
                    hdc,
                    &meta,
                    pad_l,
                    rc.top + scale(60, dpi),
                    inner_w,
                    scale(18, dpi),
                    d.fonts.mono,
                    COLOR_TEXT_MUTED,
                );
                let is_up = sel.is_some_and(|a| a.status.is_up());
                let badge_text = sel
                    .map(|a| a.status.to_string())
                    .unwrap_or_else(|| "None".to_owned());
                let (bg, fg, dot) = if is_up {
                    (COLOR_SUCCESS_BG, COLOR_SUCCESS_TEXT, Some(COLOR_SUCCESS))
                } else {
                    (COLOR_ERROR_BG, COLOR_ERROR_TEXT, Some(COLOR_ERROR))
                };
                draw_pill(
                    hdc,
                    pad_r - scale(66, dpi),
                    rc.top + scale(16, dpi),
                    scale(66, dpi),
                    scale(22, dpi),
                    &badge_text,
                    bg,
                    fg,
                    dot,
                    d,
                );
            }
            1 => {
                draw_label_caps(hdc, "ACTIVE DNS", pad_l, rc.top + scale(14, dpi), pad_r, d);
                let active_dns = sel
                    .map(|a| {
                        let v4: Vec<_> = a.dns_servers.iter().filter(|ip| ip.is_ipv4()).collect();
                        if !v4.is_empty() {
                            v4.iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(", ")
                        } else {
                            join_or_dash(&a.dns_servers)
                        }
                    })
                    .unwrap_or_else(|| "—".to_owned());
                draw_text_line(
                    hdc,
                    &active_dns,
                    pad_l,
                    rc.top + scale(36, dpi),
                    inner_w - scale(68, dpi),
                    scale(20, dpi),
                    d.fonts.mono_bold,
                    COLOR_TEXT_MAIN,
                );
                let mode = dns_cfg
                    .map(format_dns_mode_short)
                    .unwrap_or_else(|| "—".to_owned());
                let desc = if mode.starts_with("DHCP") {
                    "Assigned automatically by router"
                } else {
                    "Custom static DNS configured"
                };
                draw_text_line(
                    hdc,
                    desc,
                    pad_l,
                    rc.top + scale(60, dpi),
                    inner_w,
                    scale(18, dpi),
                    d.fonts.small,
                    COLOR_TEXT_MUTED,
                );
                let (bg, fg) = if mode.starts_with("Static") {
                    (COLOR_PRIMARY_BADGE_BG, COLOR_PRIMARY)
                } else {
                    (COLOR_NEUTRAL_BG, COLOR_TEXT_MUTED)
                };
                let short_pill = if mode == "DHCP / Static v6" {
                    "DHCP + v6"
                } else {
                    mode.as_str()
                };
                let pill_w = if short_pill.len() > 6 {
                    scale(82, dpi)
                } else {
                    scale(62, dpi)
                };
                draw_pill(
                    hdc,
                    pad_r - pill_w,
                    rc.top + scale(16, dpi),
                    pill_w,
                    scale(22, dpi),
                    short_pill,
                    bg,
                    fg,
                    None,
                    d,
                );
            }
            _ => {
                draw_label_caps(
                    hdc,
                    "IPV4 & GATEWAY",
                    pad_l,
                    rc.top + scale(14, dpi),
                    pad_r,
                    d,
                );
                let ipv4 = sel
                    .and_then(|a| a.ipv4_addresses.first())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "—".to_owned());
                draw_text_line(
                    hdc,
                    &ipv4,
                    pad_l,
                    rc.top + scale(36, dpi),
                    inner_w,
                    scale(20, dpi),
                    d.fonts.mono_bold,
                    COLOR_TEXT_MAIN,
                );
                let gw = sel
                    .map(|a| format!("GW: {}", join_or_dash(&a.default_gateways)))
                    .unwrap_or_else(|| "GW: —".to_owned());
                draw_text_line(
                    hdc,
                    &gw,
                    pad_l,
                    rc.top + scale(60, dpi),
                    inner_w,
                    scale(18, dpi),
                    d.fonts.mono,
                    COLOR_TEXT_MUTED,
                );
            }
        }
    }

    // Left Card: Network Interfaces table
    let left_card = scaled_rect(24, 250, 688, 398, dpi);
    draw_card(hdc, &left_card, dpi);
    draw_icon_chip(
        hdc,
        scale(42, dpi),
        scale(262, dpi),
        scale(30, dpi),
        COLOR_PRIMARY_SOFT,
        COLOR_PRIMARY,
        "N",
        d,
    );
    draw_text_line(
        hdc,
        "Network Interfaces",
        scale(82, dpi),
        scale(262, dpi),
        scale(200, dpi),
        scale(30, dpi),
        d.fonts.title,
        COLOR_TEXT_MAIN,
    );
    let count_str = d.visible_adapter_guids.len().to_string();
    draw_pill(
        hdc,
        scale(232, dpi),
        scale(266, dpi),
        scale(28, dpi),
        scale(22, dpi),
        &count_str,
        COLOR_SECONDARY_SOFT,
        COLOR_SECONDARY_TEXT,
        None,
        d,
    );
    // Header bottom rule
    fill_rect_color(
        hdc,
        &RECT {
            left: left_card.left + 1,
            top: scale(303, dpi),
            right: left_card.right - 1,
            bottom: scale(304, dpi),
        },
        COLOR_BORDER,
    );

    // Table header strip
    let th_rc = RECT {
        left: left_card.left + 1,
        top: scale(304, dpi),
        right: left_card.right - 1,
        bottom: scale(340, dpi),
    };
    fill_rect_color(hdc, &th_rc, COLOR_INSET_BG);
    fill_rect_color(
        hdc,
        &RECT {
            left: th_rc.left,
            top: th_rc.bottom - 1,
            right: th_rc.right,
            bottom: th_rc.bottom,
        },
        COLOR_BORDER,
    );
    let cols = [
        (60, 128, "ADAPTER"),
        (192, 76, "STATUS"),
        (272, 92, "SPEED"),
        (368, 114, "IPV4"),
        (486, 128, "ACTIVE DNS"),
        (618, 82, "MODE"),
    ];
    for (cx, cw, label) in cols {
        draw_label_caps(
            hdc,
            label,
            scale(cx, dpi),
            th_rc.top + scale(10, dpi),
            scale(cx + cw, dpi),
            d,
        );
    }

    // Table rows
    let row_h = scale(44, dpi);
    for vis_i in 0..5 {
        let idx = d.adapters_scroll.saturating_add(vis_i);
        let Some(guid) = d.visible_adapter_guids.get(idx) else {
            break;
        };
        let Some(a) = d.cached_adapters.iter().find(|ad| &ad.id.guid == guid) else {
            continue;
        };
        let ry = scale(340, dpi) + vis_i as i32 * row_h;
        let row_rc = RECT {
            left: left_card.left + 1,
            top: ry,
            right: left_card.right - 1,
            bottom: ry + row_h,
        };
        let is_sel = idx == d.selected_adapter_idx;
        if is_sel {
            fill_rect_color(hdc, &row_rc, COLOR_ROW_SELECTED);
        }
        fill_rect_color(
            hdc,
            &RECT {
                left: row_rc.left,
                top: row_rc.bottom - 1,
                right: row_rc.right,
                bottom: row_rc.bottom,
            },
            COLOR_BORDER,
        );
        // Radio dot
        let rcy = ry + row_h / 2;
        let outer = RECT {
            left: scale(38, dpi),
            top: rcy - scale(7, dpi),
            right: scale(52, dpi),
            bottom: rcy + scale(7, dpi),
        };
        draw_circle(
            hdc,
            &outer,
            COLOR_CARD_BG,
            if is_sel {
                COLOR_PRIMARY
            } else {
                COLOR_TEXT_OUTLINE
            },
        );
        if is_sel {
            let inner = RECT {
                left: scale(41, dpi),
                top: rcy - scale(4, dpi),
                right: scale(49, dpi),
                bottom: rcy + scale(4, dpi),
            };
            draw_circle(hdc, &inner, COLOR_PRIMARY, COLOR_PRIMARY);
        }

        let name = if a.has_default_route {
            format!("{} *", a.friendly_name)
        } else {
            a.friendly_name.clone()
        };
        draw_text_line(
            hdc,
            &name,
            scale(60, dpi),
            ry,
            scale(128, dpi),
            row_h,
            d.fonts.body_semi,
            COLOR_TEXT_MAIN,
        );

        let (sbg, sfg, sdot) = if a.status.is_up() {
            (COLOR_SUCCESS_BG, COLOR_SUCCESS_TEXT, Some(COLOR_SUCCESS))
        } else {
            (COLOR_ERROR_BG, COLOR_ERROR_TEXT, Some(COLOR_ERROR))
        };
        draw_pill(
            hdc,
            scale(192, dpi),
            ry + scale(11, dpi),
            scale(62, dpi),
            scale(22, dpi),
            &a.status.to_string(),
            sbg,
            sfg,
            sdot,
            d,
        );

        let spd = format_link_speed(a.link_speed_bps());
        draw_text_line(
            hdc,
            &spd,
            scale(272, dpi),
            ry,
            scale(92, dpi),
            row_h,
            d.fonts.mono,
            COLOR_TEXT_MAIN,
        );
        let v4 = a
            .ipv4_addresses
            .first()
            .map(ToString::to_string)
            .unwrap_or_else(|| "—".to_owned());
        draw_text_line(
            hdc,
            &v4,
            scale(368, dpi),
            ry,
            scale(114, dpi),
            row_h,
            d.fonts.mono,
            COLOR_TEXT_MAIN,
        );
        let dns_s = {
            let v4: Vec<_> = a.dns_servers.iter().filter(|ip| ip.is_ipv4()).collect();
            if !v4.is_empty() {
                v4.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            } else {
                join_or_dash(&a.dns_servers)
            }
        };
        draw_text_line(
            hdc,
            &dns_s,
            scale(486, dpi),
            ry,
            scale(128, dpi),
            row_h,
            d.fonts.mono,
            COLOR_TEXT_MAIN,
        );
        let mode = find_dns_cfg(&d.cached_dns, &a.id.guid)
            .map(format_dns_mode_short)
            .unwrap_or_else(|| "—".to_owned());
        let (mbg, mfg) = if mode.starts_with("Static") {
            (COLOR_PRIMARY_BADGE_BG, COLOR_PRIMARY)
        } else {
            (COLOR_NEUTRAL_BG, COLOR_TEXT_MUTED)
        };
        draw_pill(
            hdc,
            scale(618, dpi),
            ry + scale(11, dpi),
            scale(74, dpi),
            scale(22, dpi),
            &mode,
            mbg,
            mfg,
            None,
            d,
        );
    }

    // Untruncated Address Inspector footer
    let insp_rc = RECT {
        left: left_card.left + 1,
        top: scale(566, dpi),
        right: left_card.right - 1,
        bottom: left_card.bottom - 1,
    };
    fill_rect_color(hdc, &insp_rc, COLOR_INSET_BG);
    fill_rect_color(
        hdc,
        &RECT {
            left: insp_rc.left,
            top: insp_rc.top,
            right: insp_rc.right,
            bottom: insp_rc.top + 1,
        },
        COLOR_BORDER,
    );
    draw_label_caps(
        hdc,
        "FULL IPV6 ADDRESS",
        scale(44, dpi),
        scale(578, dpi),
        scale(420, dpi),
        d,
    );
    let full_v6 = sel
        .and_then(|a| a.ipv6_addresses.first())
        .map(ToString::to_string)
        .unwrap_or_else(|| "None".to_owned());
    let mut v6_rc = scaled_rect(44, 598, 390, 42, dpi);
    draw_text_styled(
        hdc,
        &full_v6,
        &mut v6_rc,
        d.fonts.mono,
        COLOR_TEXT_MAIN,
        DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
    );
    draw_label_caps(
        hdc,
        "DEFAULT GATEWAYS",
        scale(450, dpi),
        scale(578, dpi),
        scale(694, dpi),
        d,
    );
    if d.visible_adapter_guids.len() > 5 {
        let mut sc_rc = RECT {
            left: scale(520, dpi),
            top: scale(578, dpi),
            right: scale(694, dpi),
            bottom: scale(594, dpi),
        };
        let end_n = (d.adapters_scroll + 5).min(d.visible_adapter_guids.len());
        draw_text_styled(
            hdc,
            &format!(
                "{}–{} of {} • Scroll ↓",
                d.adapters_scroll + 1,
                end_n,
                d.visible_adapter_guids.len()
            ),
            &mut sc_rc,
            d.fonts.small,
            COLOR_TEXT_OUTLINE,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
    }
    let full_gw = sel
        .map(|a| join_or_dash(&a.default_gateways))
        .unwrap_or_else(|| "—".to_owned());
    let mut gw_rc = scaled_rect(450, 598, 244, 42, dpi);
    draw_text_styled(
        hdc,
        &full_gw,
        &mut gw_rc,
        d.fonts.mono,
        COLOR_TEXT_MAIN,
        DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
    );

    // Right Card: Switch Adapter DNS
    let right_card = scaled_rect(732, 250, 348, 398, dpi);
    draw_card(hdc, &right_card, dpi);
    draw_icon_chip(
        hdc,
        scale(752, dpi),
        scale(268, dpi),
        scale(32, dpi),
        COLOR_PRIMARY_SOFT,
        COLOR_PRIMARY,
        "D",
        d,
    );
    draw_text_line(
        hdc,
        "Switch Adapter DNS",
        scale(794, dpi),
        scale(266, dpi),
        scale(260, dpi),
        scale(20, dpi),
        d.fonts.title,
        COLOR_TEXT_MAIN,
    );
    let target_sub = sel
        .map(|a| {
            if a.has_default_route {
                format!("Target: {} (Active Uplink)", a.friendly_name)
            } else {
                format!("Target: {}", a.friendly_name)
            }
        })
        .unwrap_or_else(|| "Target: None".to_owned());
    draw_text_line(
        hdc,
        &target_sub,
        scale(794, dpi),
        scale(287, dpi),
        scale(266, dpi),
        scale(18, dpi),
        d.fonts.small,
        COLOR_TEXT_MUTED,
    );
    draw_text_line(
        hdc,
        "DNS Profile",
        scale(752, dpi),
        scale(328, dpi),
        scale(260, dpi),
        scale(18, dpi),
        d.fonts.body_semi,
        COLOR_TEXT_MAIN,
    );

    // Profile Preview inset box
    let prev_rc = scaled_rect(752, 396, 308, 118, dpi);
    draw_round_rect(
        hdc,
        &prev_rc,
        scale(8, dpi),
        COLOR_INSET_BG,
        COLOR_BORDER,
        1,
    );
    draw_label_caps(
        hdc,
        "PROFILE PREVIEW",
        prev_rc.left + scale(14, dpi),
        prev_rc.top + scale(12, dpi),
        prev_rc.right - scale(14, dpi),
        d,
    );
    let preview_prof = get_combo_sel(d.cb_adapter_profile)
        .and_then(|idx| d.profile_keys.get(idx))
        .and_then(|key| d.cached_profiles.iter().find(|p| &p.key == key));
    if let Some(p) = preview_prof {
        let (v4_s, v6_s) = match &p.config {
            DnsConfig::Dhcp => ("Router-assigned (DHCP)".to_owned(), "—".to_owned()),
            DnsConfig::Static { ipv4, ipv6 } => (
                format!("IPv4: {}", join_or_dash(ipv4)),
                format!("IPv6: {}", join_or_dash(ipv6)),
            ),
        };
        let ping_s = format_ping_label(p.last_latency_ms, p.last_latency_tested_unix);
        let extra = format!(
            "DoH: {} • DoT: {} • {}",
            p.doh.mode.label(),
            p.dot.mode.label(),
            ping_s
        );
        draw_text_line(
            hdc,
            &v4_s,
            prev_rc.left + scale(14, dpi),
            prev_rc.top + scale(34, dpi),
            prev_rc.right - prev_rc.left - scale(28, dpi),
            scale(20, dpi),
            d.fonts.mono,
            COLOR_TEXT_MAIN,
        );
        draw_text_line(
            hdc,
            &v6_s,
            prev_rc.left + scale(14, dpi),
            prev_rc.top + scale(58, dpi),
            prev_rc.right - prev_rc.left - scale(28, dpi),
            scale(20, dpi),
            d.fonts.mono,
            COLOR_TEXT_MUTED,
        );
        draw_text_line(
            hdc,
            &extra,
            prev_rc.left + scale(14, dpi),
            prev_rc.top + scale(84, dpi),
            prev_rc.right - prev_rc.left - scale(28, dpi),
            scale(20, dpi),
            d.fonts.small,
            COLOR_PRIMARY,
        );
    }

    // Divider above action buttons
    fill_rect_color(
        hdc,
        &RECT {
            left: scale(752, dpi),
            top: scale(529, dpi),
            right: scale(1060, dpi),
            bottom: scale(530, dpi),
        },
        COLOR_BORDER,
    );
}

// ---------------------------------------------------------------------------
// Tab 1: DNS Profiles (Master-Detail Split with Categories, Ping Sort & 1/2 Mix)
// ---------------------------------------------------------------------------

fn paint_tab_profiles(hdc: HDC, d: &DashboardInternals) {
    let dpi = d.dpi;
    let filtered = filtered_profile_indices(d);

    // Left Card: Saved DNS Profiles
    let left_card = scaled_rect(24, 144, 610, 504, dpi);
    draw_card(hdc, &left_card, dpi);
    draw_icon_chip(
        hdc,
        scale(40, dpi),
        scale(155, dpi),
        scale(30, dpi),
        COLOR_PRIMARY_SOFT,
        COLOR_PRIMARY,
        "P",
        d,
    );
    draw_text_line(
        hdc,
        "Saved DNS Profiles",
        scale(78, dpi),
        scale(155, dpi),
        scale(148, dpi),
        scale(30, dpi),
        d.fonts.title,
        COLOR_TEXT_MAIN,
    );
    let count_s = if filtered.len() == d.cached_profiles.len() {
        d.cached_profiles.len().to_string()
    } else {
        format!("{}/{}", filtered.len(), d.cached_profiles.len())
    };
    let count_w = if count_s.len() > 2 {
        scale(42, dpi)
    } else {
        scale(28, dpi)
    };
    draw_pill(
        hdc,
        scale(226, dpi),
        scale(159, dpi),
        count_w,
        scale(22, dpi),
        &count_s,
        COLOR_SECONDARY_SOFT,
        COLOR_SECONDARY_TEXT,
        None,
        d,
    );

    // Category filter strip background
    let cat_rc = RECT {
        left: left_card.left + 1,
        top: scale(192, dpi),
        right: left_card.right - 1,
        bottom: scale(228, dpi),
    };
    fill_rect_color(hdc, &cat_rc, COLOR_INSET_BG);
    fill_rect_color(
        hdc,
        &RECT {
            left: cat_rc.left,
            top: cat_rc.top,
            right: cat_rc.right,
            bottom: cat_rc.top + 1,
        },
        COLOR_BORDER,
    );
    let strip_note = if d.mix_mode {
        "Pick #1 primary, then #2 alt"
    } else if d.sort_by_ping {
        "Sorted fastest first"
    } else {
        ""
    };
    if !strip_note.is_empty() {
        let mut note_rc = RECT {
            left: scale(434, dpi),
            top: cat_rc.top,
            right: scale(618, dpi),
            bottom: cat_rc.bottom,
        };
        draw_text_styled(
            hdc,
            strip_note,
            &mut note_rc,
            d.fonts.small,
            if d.mix_mode {
                COLOR_PRIMARY
            } else {
                COLOR_TEXT_OUTLINE
            },
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
        );
    }

    // Table header
    let th_rc = RECT {
        left: left_card.left + 1,
        top: scale(228, dpi),
        right: left_card.right - 1,
        bottom: scale(261, dpi),
    };
    fill_rect_color(hdc, &th_rc, COLOR_INSET_BG);
    fill_rect_color(
        hdc,
        &RECT {
            left: th_rc.left,
            top: th_rc.top,
            right: th_rc.right,
            bottom: th_rc.top + 1,
        },
        COLOR_BORDER,
    );
    fill_rect_color(
        hdc,
        &RECT {
            left: th_rc.left,
            top: th_rc.bottom - 1,
            right: th_rc.right,
            bottom: th_rc.bottom,
        },
        COLOR_BORDER,
    );
    for (cx, cw, label) in [
        (38, 174, "PROVIDER"),
        (216, 52, "MODE"),
        (274, 100, "DOH / DOT"),
        (460, 160, "IPV4"),
    ] {
        draw_label_caps(
            hdc,
            label,
            scale(cx, dpi),
            th_rc.top + scale(8, dpi),
            scale(cx + cw, dpi),
            d,
        );
    }

    // Empty filter state
    if filtered.is_empty() {
        let mut empty_title = scaled_rect(60, 380, 538, 28, dpi);
        draw_text_styled(
            hdc,
            &format!("No profiles match “{}”", d.active_category),
            &mut empty_title,
            d.fonts.title,
            COLOR_TEXT_MAIN,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
        let mut empty_sub = scaled_rect(60, 412, 538, 24, dpi);
        draw_text_styled(
            hdc,
            "Select “All” above to view every saved DNS profile, or add one on the right.",
            &mut empty_sub,
            d.fonts.small,
            COLOR_TEXT_MUTED,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
    }

    // Rows (7 spacious two-line rows: Display Name + `key • Category`)
    let row_h = scale(49, dpi);
    for vis_i in 0..7 {
        let pos = d.profiles_scroll.saturating_add(vis_i);
        let Some(&idx) = filtered.get(pos) else {
            break;
        };
        let Some(p) = d.cached_profiles.get(idx) else {
            continue;
        };
        let ry = scale(261, dpi) + vis_i as i32 * row_h;
        let row_rc = RECT {
            left: left_card.left + 1,
            top: ry,
            right: left_card.right - 1,
            bottom: ry + row_h,
        };
        let is_mix_1 = d.mix_mode && d.mix_primary_key.as_deref() == Some(p.key.as_str());
        let is_mix_2 = d.mix_mode && d.mix_alternate_key.as_deref() == Some(p.key.as_str());
        if is_mix_1 {
            fill_rect_color(hdc, &row_rc, COLOR_PRIMARY_SOFT);
        } else if is_mix_2 || d.selected_profile_idx == Some(idx) {
            fill_rect_color(hdc, &row_rc, COLOR_ROW_SELECTED);
        }
        fill_rect_color(
            hdc,
            &RECT {
                left: row_rc.left,
                top: row_rc.bottom - 1,
                right: row_rc.right,
                bottom: row_rc.bottom,
            },
            COLOR_BORDER,
        );

        let mut text_x = scale(38, dpi);
        let mut text_w = scale(174, dpi);
        if is_mix_1 || is_mix_2 {
            let badge_sz = scale(20, dpi);
            let b_top = ry + (row_h - badge_sz) / 2;
            let b_rc = RECT {
                left: scale(36, dpi),
                top: b_top,
                right: scale(36, dpi) + badge_sz,
                bottom: b_top + badge_sz,
            };
            let bg = if is_mix_1 {
                COLOR_PRIMARY
            } else {
                COLOR_MIX_ALT
            };
            draw_circle(hdc, &b_rc, bg, bg);
            let mut bt = b_rc;
            draw_text_styled(
                hdc,
                if is_mix_1 { "1" } else { "2" },
                &mut bt,
                d.fonts.small_bold,
                COLOR_CARD_BG,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
            text_x = scale(62, dpi);
            text_w = scale(150, dpi);
        }

        draw_text_line(
            hdc,
            &p.display_name,
            text_x,
            ry + scale(6, dpi),
            text_w,
            scale(19, dpi),
            d.fonts.body_semi,
            COLOR_TEXT_MAIN,
        );
        let cat = cached_profile_category(p);
        let meta = if is_mix_1 {
            format!("{} • #1 Primary", p.key)
        } else if is_mix_2 {
            format!("{} • #2 Alternate", p.key)
        } else {
            format!("{} • {cat}", p.key)
        };
        draw_text_line(
            hdc,
            &meta,
            text_x,
            ry + scale(25, dpi),
            text_w,
            scale(17, dpi),
            d.fonts.small,
            COLOR_TEXT_OUTLINE,
        );

        let (mode_str, mbg, mfg, ipv4_str) = match &p.config {
            DnsConfig::Dhcp => ("DHCP", COLOR_NEUTRAL_BG, COLOR_TEXT_MUTED, "—".to_owned()),
            DnsConfig::Static { ipv4, .. } => (
                "Static",
                COLOR_PRIMARY_BADGE_BG,
                COLOR_PRIMARY,
                join_or_dash(ipv4),
            ),
        };
        draw_pill(
            hdc,
            scale(216, dpi),
            ry + scale(13, dpi),
            scale(52, dpi),
            scale(22, dpi),
            mode_str,
            mbg,
            mfg,
            None,
            d,
        );

        let (enc_lbl, dbg, dfg) = match (p.doh.mode, p.dot.mode) {
            (DohMode::Off, DotMode::Off) => ("Plain DNS", COLOR_INSET_BG, COLOR_TEXT_OUTLINE),
            (DohMode::Off, DotMode::Strict) => {
                ("DoT Strict", COLOR_PRIMARY_BADGE_BG, COLOR_PRIMARY)
            }
            (DohMode::Off, _) => ("DoT Auto", COLOR_SECONDARY_SOFT, COLOR_SECONDARY_TEXT),
            (DohMode::Strict, DotMode::Off) => {
                ("DoH Strict", COLOR_PRIMARY_BADGE_BG, COLOR_PRIMARY)
            }
            (DohMode::AutoFallback, DotMode::Off) => {
                ("DoH Fallback", COLOR_SECONDARY_SOFT, COLOR_SECONDARY_TEXT)
            }
            (_, DotMode::Off) => ("DoH Auto", COLOR_SECONDARY_SOFT, COLOR_SECONDARY_TEXT),
            (_, _) => ("DoH + DoT", COLOR_PRIMARY_BADGE_BG, COLOR_PRIMARY),
        };
        draw_pill(
            hdc,
            scale(274, dpi),
            ry + scale(13, dpi),
            scale(100, dpi),
            scale(22, dpi),
            enc_lbl,
            dbg,
            dfg,
            None,
            d,
        );

        let ping_lbl = format_ping_label(p.last_latency_ms, p.last_latency_tested_unix);
        let (pbg, pfg) = match (p.last_latency_ms, p.last_latency_tested_unix) {
            (Some(ms), _) if ms <= 80 => (COLOR_SUCCESS_BG, COLOR_SUCCESS_TEXT),
            (Some(ms), _) if ms <= 200 => (COLOR_WARNING_BG, COLOR_WARNING_TEXT),
            (Some(_), _) | (None, Some(_)) => (COLOR_ERROR_BG, COLOR_ERROR_TEXT),
            (None, None) => (COLOR_INSET_BG, COLOR_TEXT_OUTLINE),
        };
        draw_pill(
            hdc,
            scale(382, dpi),
            ry + scale(13, dpi),
            scale(68, dpi),
            scale(22, dpi),
            &ping_lbl,
            pbg,
            pfg,
            None,
            d,
        );

        draw_text_line(
            hdc,
            &ipv4_str,
            scale(460, dpi),
            ry,
            scale(160, dpi),
            row_h,
            d.fonts.mono,
            COLOR_TEXT_MUTED,
        );
    }

    // Bottom footer strip inside left card (includes scroll cue when list overflows)
    let bf_rc = RECT {
        left: left_card.left + 1,
        top: scale(604, dpi),
        right: left_card.right - 1,
        bottom: left_card.bottom - 1,
    };
    fill_rect_color(hdc, &bf_rc, COLOR_INSET_BG);
    fill_rect_color(
        hdc,
        &RECT {
            left: bf_rc.left,
            top: bf_rc.top,
            right: bf_rc.right,
            bottom: bf_rc.top + 1,
        },
        COLOR_BORDER,
    );
    let hint_text = if filtered.len() > 7 {
        let start_n = d.profiles_scroll + 1;
        let end_n = (d.profiles_scroll + 7).min(filtered.len());
        let arrows = if d.profiles_scroll == 0 {
            "Scroll ↓"
        } else if end_n >= filtered.len() {
            "Scroll ↑"
        } else {
            "Scroll ↑↓"
        };
        format!("Showing {start_n}–{end_n} of {} • {arrows}", filtered.len())
    } else if d.mix_mode {
        "Click #1 primary, then #2 alternate • Swap 1↔2 reorders".to_owned()
    } else {
        "Click a row to edit • Click PING to sort • UDP/53 RTT".to_owned()
    };
    let mut hint_rc = RECT {
        left: scale(170, dpi),
        top: bf_rc.top,
        right: bf_rc.right - scale(14, dpi),
        bottom: bf_rc.bottom,
    };
    draw_text_styled(
        hdc,
        &hint_text,
        &mut hint_rc,
        d.fonts.small,
        COLOR_TEXT_OUTLINE,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
    );

    // Right Card: Profile Editor
    let right_card = scaled_rect(654, 144, 426, 504, dpi);
    draw_card(hdc, &right_card, dpi);
    draw_icon_chip(
        hdc,
        scale(674, dpi),
        scale(156, dpi),
        scale(30, dpi),
        COLOR_PRIMARY_SOFT,
        COLOR_PRIMARY,
        "E",
        d,
    );
    draw_text_line(
        hdc,
        "Profile Editor",
        scale(714, dpi),
        scale(154, dpi),
        scale(200, dpi),
        scale(20, dpi),
        d.fonts.title,
        COLOR_TEXT_MAIN,
    );
    let ed_sub = if let (Some(k1), Some(k2)) = (&d.mix_primary_key, &d.mix_alternate_key) {
        format!("Mixing #1 {k1} + #2 {k2}")
    } else {
        d.selected_profile_idx
            .and_then(|i| d.cached_profiles.get(i))
            .map(|p| format!("Editing “{}” or choose a preset.", p.key))
            .unwrap_or_else(|| "Create a new profile or choose a preset.".to_owned())
    };
    draw_text_line(
        hdc,
        &ed_sub,
        scale(714, dpi),
        scale(173, dpi),
        scale(342, dpi),
        scale(18, dpi),
        d.fonts.small,
        COLOR_TEXT_MUTED,
    );

    draw_label_caps(
        hdc,
        "QUICK-FILL PRESETS",
        scale(674, dpi),
        scale(194, dpi),
        scale(1060, dpi),
        d,
    );

    // Field labels + high-contrast rounded edit frames
    draw_text_line(
        hdc,
        "Profile key (a–z, 0–9, -)",
        scale(674, dpi),
        scale(240, dpi),
        scale(240, dpi),
        scale(17, dpi),
        d.fonts.body_semi,
        COLOR_TEXT_MAIN,
    );
    draw_text_line(
        hdc,
        "Mode",
        scale(934, dpi),
        scale(240, dpi),
        scale(120, dpi),
        scale(17, dpi),
        d.fonts.body_semi,
        COLOR_TEXT_MAIN,
    );
    draw_input_frame(hdc, 674, 258, 248, 28, dpi);

    draw_text_line(
        hdc,
        "Display name",
        scale(674, dpi),
        scale(290, dpi),
        scale(260, dpi),
        scale(17, dpi),
        d.fonts.body_semi,
        COLOR_TEXT_MAIN,
    );
    draw_input_frame(hdc, 674, 308, 386, 28, dpi);

    draw_text_line(
        hdc,
        "IPv4 servers (comma-separated)",
        scale(674, dpi),
        scale(340, dpi),
        scale(320, dpi),
        scale(17, dpi),
        d.fonts.body_semi,
        COLOR_TEXT_MAIN,
    );
    draw_input_frame(hdc, 674, 358, 386, 28, dpi);

    draw_text_line(
        hdc,
        "IPv6 servers (optional)",
        scale(674, dpi),
        scale(390, dpi),
        scale(320, dpi),
        scale(17, dpi),
        d.fonts.body_semi,
        COLOR_TEXT_MAIN,
    );
    draw_input_frame(hdc, 674, 408, 386, 28, dpi);

    draw_text_line(
        hdc,
        "DoH (Win 11+)",
        scale(674, dpi),
        scale(440, dpi),
        scale(136, dpi),
        scale(17, dpi),
        d.fonts.body_semi,
        COLOR_TEXT_MAIN,
    );
    draw_text_line(
        hdc,
        "DoH URL (https://…)",
        scale(822, dpi),
        scale(440, dpi),
        scale(238, dpi),
        scale(17, dpi),
        d.fonts.body_semi,
        COLOR_TEXT_MAIN,
    );
    draw_input_frame(hdc, 822, 458, 238, 28, dpi);

    draw_text_line(
        hdc,
        "DoT (24H2+)",
        scale(674, dpi),
        scale(490, dpi),
        scale(136, dpi),
        scale(17, dpi),
        d.fonts.body_semi,
        COLOR_TEXT_MAIN,
    );
    draw_text_line(
        hdc,
        "DoT host (host[:853])",
        scale(822, dpi),
        scale(490, dpi),
        scale(238, dpi),
        scale(17, dpi),
        d.fonts.body_semi,
        COLOR_TEXT_MAIN,
    );
    draw_input_frame(hdc, 822, 508, 238, 28, dpi);

    // Explicit target adapter label right above Save & Apply
    let target_label = selected_adapter(d)
        .or_else(|| select_primary_adapter(&d.cached_adapters))
        .map(|a| {
            if a.has_default_route {
                format!("Applies to: {} (Active uplink)", a.friendly_name)
            } else {
                format!("Applies to: {}", a.friendly_name)
            }
        })
        .unwrap_or_else(|| "Applies to: No adapter selected".to_owned());
    draw_text_line(
        hdc,
        &target_label,
        scale(674, dpi),
        scale(541, dpi),
        scale(386, dpi),
        scale(17, dpi),
        d.fonts.small_bold,
        COLOR_PRIMARY,
    );

    // Inline feedback line right below target
    let fb_color = if d.prof_feedback_is_error {
        COLOR_ERROR
    } else {
        COLOR_TEXT_MUTED
    };
    draw_text_line(
        hdc,
        &d.prof_feedback,
        scale(674, dpi),
        scale(560, dpi),
        scale(386, dpi),
        scale(18, dpi),
        d.fonts.small,
        fb_color,
    );

    fill_rect_color(
        hdc,
        &RECT {
            left: scale(674, dpi),
            top: scale(582, dpi),
            right: scale(1060, dpi),
            bottom: scale(583, dpi),
        },
        COLOR_BORDER,
    );
}

// ---------------------------------------------------------------------------
// Tab 2: Internet Sharing (ICS)
// ---------------------------------------------------------------------------

fn paint_tab_ics(hdc: HDC, d: &DashboardInternals) {
    let dpi = d.dpi;

    // Left Card
    let left_card = scaled_rect(24, 144, 688, 444, dpi);
    draw_card(hdc, &left_card, dpi);
    draw_icon_chip(
        hdc,
        scale(48, dpi),
        scale(164, dpi),
        scale(34, dpi),
        COLOR_PRIMARY_SOFT,
        COLOR_PRIMARY,
        "S",
        d,
    );
    draw_text_line(
        hdc,
        "Internet Connection Sharing",
        scale(94, dpi),
        scale(160, dpi),
        scale(340, dpi),
        scale(24, dpi),
        d.fonts.headline,
        COLOR_TEXT_MAIN,
    );
    draw_text_line(
        hdc,
        "Bridge internet from a public uplink to a private local adapter.",
        scale(94, dpi),
        scale(185, dpi),
        scale(418, dpi),
        scale(18, dpi),
        d.fonts.small,
        COLOR_TEXT_MUTED,
    );
    let (svc_lbl, sbg, sfg, sdot) = if d.ics_service_available {
        (
            "ICS Service: Available",
            COLOR_SUCCESS_BG,
            COLOR_SUCCESS_TEXT,
            Some(COLOR_SUCCESS),
        )
    } else {
        (
            "ICS Service: Unavailable",
            COLOR_WARNING_BG,
            COLOR_WARNING_TEXT,
            Some(COLOR_WARNING),
        )
    };
    draw_pill(
        hdc,
        scale(528, dpi),
        scale(169, dpi),
        scale(160, dpi),
        scale(24, dpi),
        svc_lbl,
        sbg,
        sfg,
        sdot,
        d,
    );
    fill_rect_color(
        hdc,
        &RECT {
            left: scale(48, dpi),
            top: scale(216, dpi),
            right: scale(688, dpi),
            bottom: scale(217, dpi),
        },
        COLOR_BORDER,
    );

    // Current Active Bridge inset strip
    let bridge_rc = scaled_rect(48, 232, 640, 58, dpi);
    draw_round_rect(
        hdc,
        &bridge_rc,
        scale(8, dpi),
        COLOR_INSET_BG,
        COLOR_BORDER,
        1,
    );
    draw_text_line(
        hdc,
        "Current Active Bridge",
        scale(68, dpi),
        scale(232, dpi),
        scale(200, dpi),
        scale(58, dpi),
        d.fonts.body_semi,
        COLOR_TEXT_MAIN,
    );
    let pub_chip = scaled_rect(356, 245, 138, 32, dpi);
    draw_round_rect(
        hdc,
        &pub_chip,
        scale(6, dpi),
        COLOR_CARD_BG,
        COLOR_BORDER,
        1,
    );
    let mut pub_t = pub_chip;
    draw_text_styled(
        hdc,
        &format!("Public: {}", d.ics_public_label),
        &mut pub_t,
        d.fonts.mono,
        COLOR_TEXT_MAIN,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
    );
    let mut arr_rc = scaled_rect(498, 245, 30, 32, dpi);
    draw_text_styled(
        hdc,
        "→",
        &mut arr_rc,
        d.fonts.title,
        COLOR_TEXT_OUTLINE,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
    );
    let priv_chip = scaled_rect(532, 245, 138, 32, dpi);
    draw_round_rect(
        hdc,
        &priv_chip,
        scale(6, dpi),
        COLOR_CARD_BG,
        COLOR_BORDER,
        1,
    );
    let mut priv_t = priv_chip;
    draw_text_styled(
        hdc,
        &format!("Private: {}", d.ics_private_label),
        &mut priv_t,
        d.fonts.mono,
        COLOR_TEXT_MAIN,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
    );

    // Side-by-side adapter mapping boxes
    let src_box = scaled_rect(48, 312, 290, 112, dpi);
    draw_round_rect(
        hdc,
        &src_box,
        scale(8, dpi),
        COLOR_INSET_BG,
        COLOR_BORDER,
        1,
    );
    draw_label_caps(
        hdc,
        "SOURCE UPLINK",
        scale(64, dpi),
        scale(328, dpi),
        scale(320, dpi),
        d,
    );
    draw_text_line(
        hdc,
        "Public Adapter (Internet Source)",
        scale(64, dpi),
        scale(350, dpi),
        scale(258, dpi),
        scale(20, dpi),
        d.fonts.body_semi,
        COLOR_TEXT_MAIN,
    );

    let circle_rc = scaled_rect(350, 350, 36, 36, dpi);
    draw_circle(hdc, &circle_rc, COLOR_NEUTRAL_BG, COLOR_BORDER);
    let mut mid_arr = circle_rc;
    draw_text_styled(
        hdc,
        "→",
        &mut mid_arr,
        d.fonts.title,
        COLOR_PRIMARY,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
    );

    let dst_box = scaled_rect(398, 312, 290, 112, dpi);
    draw_round_rect(
        hdc,
        &dst_box,
        scale(8, dpi),
        COLOR_INSET_BG,
        COLOR_BORDER,
        1,
    );
    draw_label_caps(
        hdc,
        "TARGET DOWNSTREAM",
        scale(414, dpi),
        scale(328, dpi),
        scale(670, dpi),
        d,
    );
    draw_text_line(
        hdc,
        "Private Adapter (Share To)",
        scale(414, dpi),
        scale(350, dpi),
        scale(258, dpi),
        scale(20, dpi),
        d.fonts.body_semi,
        COLOR_TEXT_MAIN,
    );

    // Conditional amber warning when fewer than 2 adapters are available
    if d.ics_adapter_guids.len() < 2 {
        let warn_rc = scaled_rect(48, 444, 640, 56, dpi);
        draw_round_rect(
            hdc,
            &warn_rc,
            scale(8, dpi),
            COLOR_WARNING_BG,
            COLOR_WARNING,
            1,
        );
        let mut wt = RECT {
            left: warn_rc.left + scale(16, dpi),
            top: warn_rc.top + scale(10, dpi),
            right: warn_rc.right - scale(16, dpi),
            bottom: warn_rc.bottom - scale(8, dpi),
        };
        draw_text_styled(
            hdc,
            "Only one network adapter is currently detected. Connect a second distinct adapter (such as Wi-Fi or USB Ethernet) to enable Internet Connection Sharing.",
            &mut wt,
            d.fonts.small,
            COLOR_WARNING_TEXT,
            DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
        );
    }

    fill_rect_color(
        hdc,
        &RECT {
            left: scale(48, dpi),
            top: scale(516, dpi),
            right: scale(688, dpi),
            bottom: scale(517, dpi),
        },
        COLOR_BORDER,
    );

    // Right Card: Requirements & Rollback
    let side_card = scaled_rect(732, 144, 348, 290, dpi);
    draw_card(hdc, &side_card, dpi);
    draw_icon_chip(
        hdc,
        scale(752, dpi),
        scale(164, dpi),
        scale(32, dpi),
        COLOR_PRIMARY_SOFT,
        COLOR_PRIMARY,
        "✓",
        d,
    );
    draw_text_line(
        hdc,
        "ICS Requirements & Rollback",
        scale(794, dpi),
        scale(164, dpi),
        scale(264, dpi),
        scale(32, dpi),
        d.fonts.title,
        COLOR_TEXT_MAIN,
    );

    let items = [
        "Requires at least two distinct network adapters (one public uplink, one private downstream).",
        "Depends on the Windows SharedAccess service (status shown on the left).",
        "If the second adapter fails to enable, NetToggle RS automatically rolls back the first adapter.",
    ];
    for (i, text) in items.iter().enumerate() {
        let iy = scale(220 + i as i32 * 64, dpi);
        let dot_rc = RECT {
            left: scale(754, dpi),
            top: iy + scale(4, dpi),
            right: scale(766, dpi),
            bottom: iy + scale(16, dpi),
        };
        draw_circle(hdc, &dot_rc, COLOR_PRIMARY_SOFT, COLOR_PRIMARY);
        let mut t_rc = RECT {
            left: scale(778, dpi),
            top: iy,
            right: scale(1058, dpi),
            bottom: iy + scale(54, dpi),
        };
        draw_text_styled(
            hdc,
            text,
            &mut t_rc,
            d.fonts.small,
            COLOR_TEXT_MUTED,
            DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
        );
    }
}

// ---------------------------------------------------------------------------
// Tab 3: Snapshots & Settings
// ---------------------------------------------------------------------------

fn paint_tab_settings(hdc: HDC, d: &DashboardInternals) {
    let dpi = d.dpi;

    // Left Card 1: Last Snapshot & Initial Backup (compact height to fit Updates card below)
    let snap_card = scaled_rect(24, 144, 420, 258, dpi);
    draw_card(hdc, &snap_card, dpi);
    draw_icon_chip(
        hdc,
        scale(44, dpi),
        scale(156, dpi),
        scale(30, dpi),
        COLOR_PRIMARY_SOFT,
        COLOR_PRIMARY,
        "H",
        d,
    );
    draw_text_line(
        hdc,
        "Last Snapshot",
        scale(84, dpi),
        scale(156, dpi),
        scale(180, dpi),
        scale(30, dpi),
        d.fonts.title,
        COLOR_TEXT_MAIN,
    );
    let badge_txt = if d.has_last_snap {
        format!("{} adapter(s)", d.last_snap_adapters)
    } else {
        "None".to_owned()
    };
    draw_pill(
        hdc,
        scale(338, dpi),
        scale(160, dpi),
        scale(86, dpi),
        scale(22, dpi),
        &badge_txt,
        COLOR_NEUTRAL_BG,
        COLOR_TEXT_MUTED,
        None,
        d,
    );

    draw_label_caps(
        hdc,
        "TRIGGER REASON",
        scale(44, dpi),
        scale(194, dpi),
        scale(226, dpi),
        d,
    );
    draw_text_line(
        hdc,
        d.last_snap_reason.as_deref().unwrap_or("None yet"),
        scale(44, dpi),
        scale(210, dpi),
        scale(182, dpi),
        scale(20, dpi),
        d.fonts.mono,
        COLOR_TEXT_MAIN,
    );

    draw_label_caps(
        hdc,
        "SAVED AT",
        scale(234, dpi),
        scale(194, dpi),
        scale(424, dpi),
        d,
    );
    draw_text_line(
        hdc,
        d.last_snap_time.as_deref().unwrap_or("—"),
        scale(234, dpi),
        scale(210, dpi),
        scale(190, dpi),
        scale(20, dpi),
        d.fonts.small,
        COLOR_TEXT_MAIN,
    );

    let path_rc = scaled_rect(44, 236, 380, 62, dpi);
    draw_round_rect(
        hdc,
        &path_rc,
        scale(8, dpi),
        COLOR_INSET_BG,
        COLOR_BORDER,
        1,
    );
    draw_label_caps(
        hdc,
        "SNAPSHOT FILE",
        path_rc.left + scale(12, dpi),
        path_rc.top + scale(7, dpi),
        path_rc.right - scale(12, dpi),
        d,
    );
    let mut path_t = RECT {
        left: path_rc.left + scale(12, dpi),
        top: path_rc.top + scale(24, dpi),
        right: path_rc.right - scale(12, dpi),
        bottom: path_rc.bottom - scale(6, dpi),
    };
    draw_text_styled(
        hdc,
        &d.snapshot_path_str,
        &mut path_t,
        d.fonts.mono,
        COLOR_TEXT_MAIN,
        DT_LEFT | DT_WORDBREAK | DT_EDITCONTROL | DT_NOPREFIX,
    );

    let init_text = d.init_snap_info.as_deref().unwrap_or(
        "Initial backup (never overwritten): created automatically before your next change.",
    );
    let mut init_rc = scaled_rect(44, 305, 380, 36, dpi);
    draw_text_styled(
        hdc,
        &format!("Initial backup: {init_text}"),
        &mut init_rc,
        d.fonts.small,
        if d.has_initial_snap {
            COLOR_SUCCESS_TEXT
        } else {
            COLOR_TEXT_MUTED
        },
        DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
    );

    fill_rect_color(
        hdc,
        &RECT {
            left: scale(44, dpi),
            top: scale(346, dpi),
            right: scale(424, dpi),
            bottom: scale(347, dpi),
        },
        COLOR_BORDER,
    );

    // Left Card 2: Updates, Files & Shortcuts
    let util_card = scaled_rect(24, 416, 420, 232, dpi);
    draw_card(hdc, &util_card, dpi);
    draw_text_line(
        hdc,
        "Updates, Files & Shortcuts",
        scale(44, dpi),
        scale(427, dpi),
        scale(360, dpi),
        scale(22, dpi),
        d.fonts.title,
        COLOR_TEXT_MAIN,
    );
    let (upd_text, upd_color) = match &d.update_state {
        UpdateUiState::Idle => (
            format!(
                "Current: v{} • Check GitHub Releases for updates",
                env!("CARGO_PKG_VERSION")
            ),
            COLOR_TEXT_MUTED,
        ),
        UpdateUiState::Checking => (
            "Checking GitHub Releases for updates…".to_owned(),
            COLOR_TEXT_MUTED,
        ),
        UpdateUiState::UpToDate { latest } => (
            format!(
                "Up to date (v{}, latest v{latest})",
                env!("CARGO_PKG_VERSION")
            ),
            COLOR_SUCCESS_TEXT,
        ),
        UpdateUiState::Available(info) => (
            format!(
                "Update available: v{} (current v{})",
                info.version,
                env!("CARGO_PKG_VERSION")
            ),
            COLOR_PRIMARY,
        ),
        UpdateUiState::Installing { version } => (
            format!("Downloading & verifying v{version}…"),
            COLOR_PRIMARY,
        ),
        UpdateUiState::Failed(err) => (format!("Update error: {err}"), COLOR_ERROR),
    };
    draw_text_line(
        hdc,
        &upd_text,
        scale(44, dpi),
        scale(449, dpi),
        scale(380, dpi),
        scale(18, dpi),
        d.fonts.small,
        upd_color,
    );

    // Right Card: Notifications & Safety Guardrails
    let set_card = scaled_rect(464, 144, 616, 504, dpi);
    draw_card(hdc, &set_card, dpi);
    draw_icon_chip(
        hdc,
        scale(484, dpi),
        scale(162, dpi),
        scale(34, dpi),
        COLOR_PRIMARY_SOFT,
        COLOR_PRIMARY,
        "T",
        d,
    );
    draw_text_line(
        hdc,
        "Notifications & Safety Guardrails",
        scale(530, dpi),
        scale(159, dpi),
        scale(440, dpi),
        scale(24, dpi),
        d.fonts.headline,
        COLOR_TEXT_MAIN,
    );
    draw_text_line(
        hdc,
        "Configure link alerts, restart confirmations, and automatic rollback timing.",
        scale(530, dpi),
        scale(184, dpi),
        scale(480, dpi),
        scale(18, dpi),
        d.fonts.small,
        COLOR_TEXT_MUTED,
    );
    fill_rect_color(
        hdc,
        &RECT {
            left: scale(484, dpi),
            top: scale(214, dpi),
            right: scale(1060, dpi),
            bottom: scale(215, dpi),
        },
        COLOR_BORDER,
    );

    draw_label_caps(
        hdc,
        "ALERTS & CONFIRMATIONS",
        scale(484, dpi),
        scale(226, dpi),
        scale(1060, dpi),
        d,
    );
    let toggles = [
        (
            244,
            "Show notification when a network link drops",
            "Alerts you immediately if an active adapter loses carrier or IP connectivity.",
        ),
        (
            310,
            "Show notification when a network link recovers",
            "Sends a balloon confirmation once the adapter re-establishes an active link.",
        ),
        (
            376,
            "Ask for confirmation before restarting the active uplink adapter",
            "Prevents accidental disconnects during remote sessions or active downloads.",
        ),
    ];
    for (ty, title, desc) in toggles {
        let trc = scaled_rect(484, ty, 576, 56, dpi);
        draw_round_rect(hdc, &trc, scale(8, dpi), COLOR_INSET_BG, COLOR_BORDER, 1);
        draw_text_line(
            hdc,
            title,
            scale(502, dpi),
            scale(ty + 10, dpi),
            scale(486, dpi),
            scale(19, dpi),
            d.fonts.body_semi,
            COLOR_TEXT_MAIN,
        );
        draw_text_line(
            hdc,
            desc,
            scale(502, dpi),
            scale(ty + 30, dpi),
            scale(486, dpi),
            scale(18, dpi),
            d.fonts.small,
            COLOR_TEXT_MUTED,
        );
    }

    draw_label_caps(
        hdc,
        "TIMING & AUTO-REVERT",
        scale(484, dpi),
        scale(448, dpi),
        scale(1060, dpi),
        d,
    );
    for (ix, label, hint) in [
        (484, "Auto-revert timeout (s)", "Set to 0 to disable"),
        (681, "Restart wait delay (ms)", "Valid range: 100–30000 ms"),
        (878, "Debounce (ms)", "Valid range: 50–5000 ms"),
    ] {
        draw_text_line(
            hdc,
            label,
            scale(ix, dpi),
            scale(472, dpi),
            scale(182, dpi),
            scale(18, dpi),
            d.fonts.body_semi,
            COLOR_TEXT_MAIN,
        );
        draw_input_frame(hdc, ix, 494, 182, 30, dpi);
        draw_text_line(
            hdc,
            hint,
            scale(ix, dpi),
            scale(529, dpi),
            scale(182, dpi),
            scale(16, dpi),
            d.fonts.small,
            COLOR_TEXT_OUTLINE,
        );
    }

    fill_rect_color(
        hdc,
        &RECT {
            left: scale(484, dpi),
            top: scale(578, dpi),
            right: scale(1060, dpi),
            bottom: scale(579, dpi),
        },
        COLOR_BORDER,
    );
}

fn format_ping_label(latency_ms: Option<u32>, tested_unix: Option<u64>) -> String {
    match (latency_ms, tested_unix) {
        (Some(ms), _) => format!("{ms} ms"),
        (None, Some(_)) => "Timeout".to_owned(),
        (None, None) => "—".to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Low-level GDI Drawing Primitives (RAII-guarded)
// ---------------------------------------------------------------------------

fn scaled_rect(x: i32, y: i32, w: i32, h: i32, dpi: u32) -> RECT {
    RECT {
        left: scale(x, dpi),
        top: scale(y, dpi),
        right: scale(x + w, dpi),
        bottom: scale(y + h, dpi),
    }
}

fn lerp_color(a: COLORREF, b: COLORREF, t: f32) -> COLORREF {
    let ar = (a.0 & 0xFF) as f32;
    let ag = ((a.0 >> 8) & 0xFF) as f32;
    let ab = ((a.0 >> 16) & 0xFF) as f32;
    let br = (b.0 & 0xFF) as f32;
    let bg = ((b.0 >> 8) & 0xFF) as f32;
    let bb = ((b.0 >> 16) & 0xFF) as f32;
    rgb(
        (ar + (br - ar) * t).round() as u8,
        (ag + (bg - ag) * t).round() as u8,
        (ab + (bb - ab) * t).round() as u8,
    )
}

fn fill_rect_color(hdc: HDC, rc: &RECT, color: COLORREF) {
    // SAFETY: Brush is deleted automatically by `GdiObjectGuard`.
    let brush = unsafe { CreateSolidBrush(color) };
    let _g = GdiObjectGuard(HGDIOBJ(brush.0));
    unsafe {
        FillRect(hdc, rc, brush);
    }
}

fn draw_round_rect(hdc: HDC, rc: &RECT, radius: i32, fill: COLORREF, border: COLORREF, pen_w: i32) {
    // SAFETY: Pen and brush are owned and released by `GdiObjectGuard`.
    unsafe {
        let brush = CreateSolidBrush(fill);
        let _bg = GdiObjectGuard(HGDIOBJ(brush.0));
        let pen = CreatePen(PS_SOLID, pen_w, border);
        let _pg = GdiObjectGuard(HGDIOBJ(pen.0));
        let old_b = SelectObject(hdc, HGDIOBJ(brush.0));
        let old_p = SelectObject(hdc, HGDIOBJ(pen.0));
        let _ = RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius, radius);
        SelectObject(hdc, old_b);
        SelectObject(hdc, old_p);
    }
}

fn draw_circle(hdc: HDC, rc: &RECT, fill: COLORREF, border: COLORREF) {
    // SAFETY: Pen and brush are owned and released by `GdiObjectGuard`.
    unsafe {
        let brush = CreateSolidBrush(fill);
        let _bg = GdiObjectGuard(HGDIOBJ(brush.0));
        let pen = CreatePen(PS_SOLID, 1, border);
        let _pg = GdiObjectGuard(HGDIOBJ(pen.0));
        let old_b = SelectObject(hdc, HGDIOBJ(brush.0));
        let old_p = SelectObject(hdc, HGDIOBJ(pen.0));
        let _ = Ellipse(hdc, rc.left, rc.top, rc.right, rc.bottom);
        SelectObject(hdc, old_b);
        SelectObject(hdc, old_p);
    }
}

fn draw_line(hdc: HDC, x1: i32, y1: i32, x2: i32, y2: i32, color: COLORREF, width: i32) {
    // SAFETY: Pen is owned and released by `GdiObjectGuard`.
    unsafe {
        let pen = CreatePen(PS_SOLID, width, color);
        let _pg = GdiObjectGuard(HGDIOBJ(pen.0));
        let old_p = SelectObject(hdc, HGDIOBJ(pen.0));
        let _ = MoveToEx(hdc, x1, y1, None);
        let _ = LineTo(hdc, x2, y2);
        SelectObject(hdc, old_p);
    }
}

fn draw_check_glyph(hdc: HDC, rc: &RECT, color: COLORREF, dpi: u32) {
    let x1 = rc.left + scale(4, dpi);
    let y1 = rc.top + scale(8, dpi);
    let x2 = rc.left + scale(7, dpi);
    let y2 = rc.top + scale(11, dpi);
    let x3 = rc.left + scale(12, dpi);
    let y3 = rc.top + scale(5, dpi);
    draw_line(hdc, x1, y1, x2, y2, color, 2);
    draw_line(hdc, x2, y2, x3, y3, color, 2);
}

fn draw_card(hdc: HDC, rc: &RECT, dpi: u32) {
    let shadow = RECT {
        left: rc.left,
        top: rc.top + 1,
        right: rc.right,
        bottom: rc.bottom + 2,
    };
    draw_round_rect(hdc, &shadow, scale(14, dpi), COLOR_SHADOW, COLOR_SHADOW, 1);
    draw_round_rect(hdc, rc, scale(14, dpi), COLOR_CARD_BG, COLOR_BORDER, 1);
}

fn draw_focus_ring(hdc: HDC, rc: &RECT, radius: i32, color: COLORREF) {
    // SAFETY: Draws a hollow 2px rounded focus perimeter using stock `NULL_BRUSH`.
    unsafe {
        let null_brush = GetStockObject(NULL_BRUSH);
        let pen = CreatePen(PS_SOLID, 2, color);
        let _pg = GdiObjectGuard(HGDIOBJ(pen.0));
        let old_b = SelectObject(hdc, null_brush);
        let old_p = SelectObject(hdc, HGDIOBJ(pen.0));
        let _ = RoundRect(
            hdc,
            rc.left + 1,
            rc.top + 1,
            rc.right - 1,
            rc.bottom - 1,
            radius,
            radius,
        );
        SelectObject(hdc, old_b);
        SelectObject(hdc, old_p);
    }
}

fn draw_input_frame(hdc: HDC, x: i32, y: i32, w: i32, h: i32, dpi: u32) {
    let rc = scaled_rect(x, y, w, h, dpi);
    draw_round_rect(
        hdc,
        &rc,
        scale(6, dpi),
        COLOR_CARD_BG,
        COLOR_CONTROL_BORDER,
        1,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_icon_chip(
    hdc: HDC,
    x: i32,
    y: i32,
    sz: i32,
    bg: COLORREF,
    fg: COLORREF,
    glyph: &str,
    d: &DashboardInternals,
) {
    let rc = RECT {
        left: x,
        top: y,
        right: x + sz,
        bottom: y + sz,
    };
    draw_round_rect(hdc, &rc, scale(8, d.dpi), bg, bg, 1);
    let cx = (rc.left + rc.right) / 2;
    let cy = (rc.top + rc.bottom) / 2;
    let s = scale(1, d.dpi).max(1);
    match glyph {
        "N" => {
            draw_line(hdc, cx - 6 * s, cy + 2 * s, cx + 6 * s, cy + 2 * s, fg, 2);
            draw_line(hdc, cx, cy - 5 * s, cx, cy + 2 * s, fg, 2);
            for (nx, ny) in [
                (cx, cy - 5 * s),
                (cx - 6 * s, cy + 5 * s),
                (cx + 6 * s, cy + 5 * s),
            ] {
                draw_circle(
                    hdc,
                    &RECT {
                        left: nx - 2 * s,
                        top: ny - 2 * s,
                        right: nx + 2 * s,
                        bottom: ny + 2 * s,
                    },
                    fg,
                    fg,
                );
            }
        }
        "D" | "P" => {
            for dy in [-5, 1] {
                let bar = RECT {
                    left: cx - 7 * s,
                    top: cy + dy * s,
                    right: cx + 7 * s,
                    bottom: cy + (dy + 4) * s,
                };
                draw_round_rect(hdc, &bar, 2 * s, bg, fg, 1);
                draw_circle(
                    hdc,
                    &RECT {
                        left: bar.left + 2 * s,
                        top: bar.top + s,
                        right: bar.left + 4 * s,
                        bottom: bar.top + 3 * s,
                    },
                    fg,
                    fg,
                );
            }
        }
        "E" => {
            draw_line(hdc, cx - 5 * s, cy + 5 * s, cx + 4 * s, cy - 4 * s, fg, 2);
            draw_line(hdc, cx - 6 * s, cy + 6 * s, cx - 3 * s, cy + 5 * s, fg, 2);
            draw_line(hdc, cx + 3 * s, cy - 6 * s, cx + 6 * s, cy - 3 * s, fg, 2);
        }
        "S" => {
            draw_line(hdc, cx - 5 * s, cy - 4 * s, cx + 5 * s, cy, fg, 2);
            draw_line(hdc, cx - 5 * s, cy + 4 * s, cx + 5 * s, cy, fg, 2);
            for (nx, ny) in [
                (cx - 5 * s, cy - 4 * s),
                (cx - 5 * s, cy + 4 * s),
                (cx + 5 * s, cy),
            ] {
                draw_circle(
                    hdc,
                    &RECT {
                        left: nx - 2 * s,
                        top: ny - 2 * s,
                        right: nx + 2 * s,
                        bottom: ny + 2 * s,
                    },
                    fg,
                    fg,
                );
            }
        }
        "H" => {
            draw_circle(
                hdc,
                &RECT {
                    left: cx - 6 * s,
                    top: cy - 6 * s,
                    right: cx + 6 * s,
                    bottom: cy + 6 * s,
                },
                bg,
                fg,
            );
            draw_line(hdc, cx, cy, cx, cy - 4 * s, fg, 2);
            draw_line(hdc, cx, cy, cx + 3 * s, cy + 2 * s, fg, 2);
        }
        "T" => {
            for (dy, kx) in [(-3, -2), (3, 3)] {
                draw_line(hdc, cx - 7 * s, cy + dy * s, cx + 7 * s, cy + dy * s, fg, 1);
                draw_circle(
                    hdc,
                    &RECT {
                        left: cx + (kx - 2) * s,
                        top: cy + (dy - 2) * s,
                        right: cx + (kx + 2) * s,
                        bottom: cy + (dy + 2) * s,
                    },
                    fg,
                    fg,
                );
            }
        }
        _ => {
            let mut trc = rc;
            draw_text_styled(
                hdc,
                glyph,
                &mut trc,
                d.fonts.body_semi,
                fg,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_pill(
    hdc: HDC,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    text: &str,
    bg: COLORREF,
    fg: COLORREF,
    dot: Option<COLORREF>,
    d: &DashboardInternals,
) {
    let rc = RECT {
        left: x,
        top: y,
        right: x + w,
        bottom: y + h,
    };
    draw_round_rect(hdc, &rc, h, bg, bg, 1);
    let text_left = if let Some(dot_col) = dot {
        let ds = scale(6, d.dpi);
        let cy = (rc.top + rc.bottom) / 2;
        let drc = RECT {
            left: rc.left + scale(8, d.dpi),
            top: cy - ds / 2,
            right: rc.left + scale(8, d.dpi) + ds,
            bottom: cy + ds / 2,
        };
        draw_circle(hdc, &drc, dot_col, dot_col);
        drc.right + scale(4, d.dpi)
    } else {
        rc.left + scale(4, d.dpi)
    };
    let mut trc = RECT {
        left: text_left,
        top: rc.top,
        right: rc.right - scale(4, d.dpi),
        bottom: rc.bottom,
    };
    draw_text_styled(
        hdc,
        text,
        &mut trc,
        d.fonts.small_bold,
        fg,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
    );
}

fn draw_label_caps(hdc: HDC, text: &str, left: i32, top: i32, right: i32, d: &DashboardInternals) {
    let mut rc = RECT {
        left,
        top,
        right,
        bottom: top + scale(16, d.dpi),
    };
    draw_text_styled(
        hdc,
        text,
        &mut rc,
        d.fonts.small_bold,
        COLOR_TEXT_OUTLINE,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_text_line(
    hdc: HDC,
    text: &str,
    left: i32,
    top: i32,
    width: i32,
    height: i32,
    font: HFONT,
    color: COLORREF,
) {
    let mut rc = RECT {
        left,
        top,
        right: left + width,
        bottom: top + height,
    };
    draw_text_styled(
        hdc,
        text,
        &mut rc,
        font,
        color,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
    );
}

fn draw_text_styled(
    hdc: HDC,
    text: &str,
    rc: &mut RECT,
    font: HFONT,
    color: COLORREF,
    flags: windows::Win32::Graphics::Gdi::DRAW_TEXT_FORMAT,
) {
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: `wide` and `rc` are live across `DrawTextW`; previous font is restored.
    unsafe {
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, color);
        let old_f = SelectObject(hdc, HGDIOBJ(font.0));
        let _ = DrawTextW(hdc, &mut wide, rc, flags);
        SelectObject(hdc, old_f);
    }
}

// ---------------------------------------------------------------------------
// Input Validation & Win32 Control Helpers
// ---------------------------------------------------------------------------

/// Validates profile editor fields before sending [`GuiCommand::SaveProfile`].
#[allow(clippy::too_many_arguments)]
pub fn validate_profile_inputs(
    key: &str,
    mode: &str,
    ipv4_raw: &str,
    ipv6_raw: &str,
    doh_mode: DohMode,
    doh_template: &str,
    dot_mode: DotMode,
    dot_host: &str,
) -> Result<(), String> {
    crate::config::normalize_profile_key(key).map_err(|e| e.to_string())?;
    if mode == "dhcp" {
        return Ok(());
    }
    let v4_tokens: Vec<&str> = ipv4_raw
        .split([',', ';', ' ', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let v6_tokens: Vec<&str> = ipv6_raw
        .split([',', ';', ' ', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if v4_tokens.is_empty() && v6_tokens.is_empty() {
        return Err("Enter at least one IPv4 or IPv6 DNS server address.".to_owned());
    }
    for t in v4_tokens {
        let addr = t
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("Invalid IPv4 address: `{t}`"))?;
        if addr.is_unspecified() {
            return Err("0.0.0.0 is not a valid DNS server address.".to_owned());
        }
    }
    for t in v6_tokens {
        let addr = t
            .parse::<Ipv6Addr>()
            .map_err(|_| format!("Invalid IPv6 address: `{t}`"))?;
        if addr.is_unspecified() {
            return Err(":: is not a valid DNS server address.".to_owned());
        }
    }
    let trimmed_url = doh_template.trim();
    if !trimmed_url.is_empty() && !is_valid_doh_template(trimmed_url) {
        return Err("DoH URL must start with `https://` and contain no spaces.".to_owned());
    }
    if doh_mode.requires_template() && trimmed_url.is_empty() {
        return Err(format!(
            "DoH mode `{}` requires an https:// template URL.",
            doh_mode.label()
        ));
    }
    let trimmed_host = dot_host.trim();
    if !trimmed_host.is_empty() && !is_valid_dot_host(trimmed_host) {
        return Err("DoT Host must be a hostname with optional :port (no https://).".to_owned());
    }
    if dot_mode.requires_host() && trimmed_host.is_empty() {
        return Err(format!(
            "DoT mode `{}` requires a hostname (e.g. one.one.one.one).",
            dot_mode.label()
        ));
    }
    Ok(())
}

fn confirm_box(hwnd: HWND, title: &str, body: &str) -> bool {
    let (Ok(w_body), Ok(w_title)) = (
        str_to_utf16_nul(body, "dialog_body"),
        str_to_utf16_nul(title, "dialog_title"),
    ) else {
        return false;
    };
    // SAFETY: NUL-terminated UTF-16 buffers stay alive throughout `MessageBoxW`.
    let res = unsafe {
        MessageBoxW(
            Some(hwnd),
            PCWSTR::from_raw(w_body.as_ptr()),
            PCWSTR::from_raw(w_title.as_ptr()),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        )
    };
    res == windows::Win32::UI::WindowsAndMessaging::IDYES
}

fn reset_combo(cb: HWND) {
    // SAFETY: Removes all entries from `COMBOBOX`.
    unsafe {
        let _ = SendMessageW(cb, CB_RESETCONTENT, Some(WPARAM(0)), Some(LPARAM(0)));
    }
}

fn add_combo_item(cb: HWND, text: &str) {
    let wide = str_to_utf16_nul(text, "combo_item").unwrap_or_else(|_| vec![0]);
    // SAFETY: `wide` is NUL-terminated and live during `CB_ADDSTRING`.
    unsafe {
        let _ = SendMessageW(
            cb,
            CB_ADDSTRING,
            Some(WPARAM(0)),
            Some(LPARAM(wide.as_ptr() as isize)),
        );
    }
}

fn set_combo_sel(cb: HWND, idx: usize) {
    // SAFETY: Selects combo item by index.
    unsafe {
        let _ = SendMessageW(cb, CB_SETCURSEL, Some(WPARAM(idx)), Some(LPARAM(0)));
    }
}

fn get_combo_sel(cb: HWND) -> Option<usize> {
    // SAFETY: Reads active selection index (`CB_ERR == -1` if none).
    let idx = unsafe { SendMessageW(cb, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))) }.0;
    usize::try_from(idx).ok()
}

fn set_text(hwnd: HWND, text: &str) {
    let wide = str_to_utf16_nul(text, "window_text").unwrap_or_else(|_| vec![0]);
    // SAFETY: `wide` is NUL-terminated and live during `SetWindowTextW`.
    unsafe {
        let _ = SetWindowTextW(hwnd, PCWSTR::from_raw(wide.as_ptr()));
    }
}

fn get_text(hwnd: HWND) -> String {
    // SAFETY: Queries required character count (excluding NUL).
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len as usize).saturating_add(1)];
    // SAFETY: `buf` is sized to hold text plus NUL terminator.
    unsafe {
        let _ = GetWindowTextW(hwnd, &mut buf);
    }
    u16_buf_to_string(&buf, "window_text").unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn validate_profile_inputs_checks_keys_ips_and_doh() {
        assert!(
            validate_profile_inputs(
                "adguard-family",
                "static",
                "94.140.14.15, 94.140.15.16",
                "2a10:50c0::bad1:ff",
                DohMode::AutoFallback,
                "https://family.adguard-dns.com/dns-query",
                DotMode::Strict,
                "family.adguard-dns.com",
            )
            .is_ok()
        );
        assert!(
            validate_profile_inputs("dhcp", "dhcp", "", "", DohMode::Off, "", DotMode::Off, "")
                .is_ok()
        );
        assert!(
            validate_profile_inputs(
                "bad key",
                "static",
                "1.1.1.1",
                "",
                DohMode::Off,
                "",
                DotMode::Off,
                ""
            )
            .is_err()
        );
        assert!(
            validate_profile_inputs(
                "empty",
                "static",
                "",
                "",
                DohMode::Off,
                "",
                DotMode::Off,
                ""
            )
            .is_err()
        );
        assert!(
            validate_profile_inputs(
                "badip",
                "static",
                "999.0.0.1",
                "",
                DohMode::Off,
                "",
                DotMode::Off,
                ""
            )
            .is_err()
        );
        assert!(
            validate_profile_inputs(
                "zero",
                "static",
                "0.0.0.0",
                "",
                DohMode::Off,
                "",
                DotMode::Off,
                ""
            )
            .is_err()
        );
        assert!(
            validate_profile_inputs(
                "zerov6",
                "static",
                "",
                "::",
                DohMode::Off,
                "",
                DotMode::Off,
                ""
            )
            .is_err()
        );
        assert!(
            validate_profile_inputs(
                "strict-no-url",
                "static",
                "1.1.1.1",
                "",
                DohMode::Strict,
                "",
                DotMode::Off,
                ""
            )
            .is_err()
        );
        assert!(
            validate_profile_inputs(
                "bad-url",
                "static",
                "1.1.1.1",
                "",
                DohMode::Auto,
                "http://insecure.example/dns",
                DotMode::Off,
                ""
            )
            .is_err()
        );
        assert!(
            validate_profile_inputs(
                "dot-no-host",
                "static",
                "1.1.1.1",
                "",
                DohMode::Off,
                "",
                DotMode::Strict,
                ""
            )
            .is_err()
        );
        assert!(
            validate_profile_inputs(
                "dot-bad-host",
                "static",
                "1.1.1.1",
                "",
                DohMode::Off,
                "",
                DotMode::AutoFallback,
                "https://one.one.one.one"
            )
            .is_err()
        );
    }

    #[test]
    fn format_dns_mode_short_summarizes_families() {
        let both_dhcp = AdapterDnsConfig {
            ipv4: DnsFamilyConfig::Dhcp,
            ipv6: DnsFamilyConfig::Dhcp,
            doh: DohSettings::default(),
            dot: DotSettings::default(),
        };
        assert_eq!(format_dns_mode_short(&both_dhcp), "DHCP");

        let v4_static = AdapterDnsConfig {
            ipv4: DnsFamilyConfig::Static {
                servers: vec![Ipv4Addr::new(94, 140, 14, 14)],
            },
            ipv6: DnsFamilyConfig::Unavailable,
            doh: DohSettings::default(),
            dot: DotSettings::default(),
        };
        assert_eq!(format_dns_mode_short(&v4_static), "Static");
    }

    #[test]
    fn format_unix_utc_renders_expected_calendar_date() {
        assert_eq!(format_unix_utc(0), "Jan 1, 1970 • 00:00 UTC");
        assert_eq!(format_unix_utc(1_766_560_000), "Dec 24, 2025 • 07:06 UTC");
    }
}
