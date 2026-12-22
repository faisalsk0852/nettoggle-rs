//! Native Windows tabbed dashboard GUI for NetToggle RS.
//!
//! Uses Common Controls v6 visual styles, Per-Monitor DPI v2 scaling, ClearType Segoe UI
//! typography, and a custom-painted status header banner. Closing the window hides it to
//! the system tray so zero-CPU background link monitoring continues uninterrupted.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context, Result};
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, CreateFontW, CreatePen, CreateSolidBrush,
    DEFAULT_CHARSET, DEFAULT_PITCH, DT_END_ELLIPSIS, DT_LEFT, DT_SINGLELINE, DT_VCENTER,
    DeleteObject, DrawTextW, Ellipse, EndPaint, FF_DONTCARE, FW_BOLD, FW_NORMAL, FW_SEMIBOLD,
    FillRect, HBRUSH, HDC, HFONT, HGDIOBJ, InvalidateRect, OUT_DEFAULT_PRECIS, PAINTSTRUCT,
    PS_SOLID, RoundRect, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{
    BST_CHECKED, BST_UNCHECKED, ICC_LISTVIEW_CLASSES, ICC_TAB_CLASSES, ICC_WIN95_CLASSES,
    INITCOMMONCONTROLSEX, InitCommonControlsEx, LVCF_SUBITEM, LVCF_TEXT, LVCF_WIDTH, LVCOLUMNW,
    LVIF_TEXT, LVITEMW, LVM_DELETEALLITEMS, LVM_GETNEXTITEM, LVM_INSERTCOLUMNW, LVM_INSERTITEMW,
    LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMTEXTW, LVN_ITEMCHANGED, LVNI_SELECTED,
    LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_REPORT, LVS_SHOWSELALWAYS, LVS_SINGLESEL, NMHDR,
    TCIF_TEXT, TCITEMW, TCM_GETCURSEL, TCM_INSERTITEMW, TCM_SETCURSEL, TCN_SELCHANGE,
};
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow, SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows::Win32::UI::WindowsAndMessaging::{
    BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CB_ADDSTRING,
    CB_GETCURSEL, CB_RESETCONTENT, CB_SETCURSEL, CBN_SELCHANGE, CBS_DROPDOWNLIST, CBS_HASSTRINGS,
    CreateWindowExW, DefWindowProcW, DestroyWindow, ES_AUTOHSCROLL, ES_NUMBER, GetClientRect,
    GetWindowTextLengthW, GetWindowTextW, HICON, IDC_ARROW, IMAGE_ICON, LR_DEFAULTSIZE, LR_SHARED,
    LoadCursorW, LoadImageW, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO, MessageBoxW, MoveWindow,
    RegisterClassW, SW_HIDE, SW_RESTORE, SW_SHOW, SendMessageW, SetForegroundWindow,
    SetWindowTextW, ShowWindow, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLOSE, WM_COMMAND,
    WM_CTLCOLORSTATIC, WM_NOTIFY, WM_PAINT, WM_SETFONT, WM_SETICON, WNDCLASSW, WS_BORDER, WS_CHILD,
    WS_CLIPCHILDREN, WS_EX_CLIENTEDGE, WS_OVERLAPPEDWINDOW, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};
use windows::core::PCWSTR;

use crate::adapters::{str_to_utf16_nul, u16_buf_to_string};
use crate::config::AppConfig;
use crate::snapshot::Snapshot;
use crate::system::is_process_elevated;
use crate::traits::{
    AdapterDnsConfig, AdapterInfo, DnsConfig, DnsFamilyConfig, IcsState, format_link_speed,
    select_primary_adapter,
};

const DASHBOARD_CLASS: &str = "NetToggleRsDashboard";
const DASHBOARD_TITLE: &str = "NetToggle RS — Network, DNS & ICS Manager";

/// Window message notifying `TrayRuntime` that the GUI queued one or more [`GuiCommand`] values.
pub const WM_GUI_COMMAND: u32 = WM_APP + 11;

// Control IDs
const ID_BTN_HDR_REFRESH: usize = 1001;
const ID_BTN_HDR_FLUSH: usize = 1002;
const ID_BTN_HDR_RESTORE: usize = 1003;
const ID_TAB_MAIN: usize = 1010;

// Tab 0: Adapters
const ID_LV_ADAPTERS: usize = 2001;
const ID_CHK_LOOPBACK: usize = 2002;
const ID_CB_ADAPTER_PROFILE: usize = 2003;
const ID_BTN_ADAPTER_APPLY: usize = 2004;
const ID_BTN_ADAPTER_RESET: usize = 2005;
const ID_BTN_ADAPTER_REFRESH: usize = 2006;

// Tab 1: DNS Profiles
const ID_LV_PROFILES: usize = 3001;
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
const ID_BTN_PROF_SAVE: usize = 3030;
const ID_BTN_PROF_NEW: usize = 3031;
const ID_BTN_PROF_DELETE: usize = 3032;
const ID_BTN_PROF_APPLY: usize = 3033;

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
const ID_CHK_NOTIFY_DROP: usize = 5010;
const ID_CHK_NOTIFY_UP: usize = 5011;
const ID_CHK_CONFIRM_UPLINK: usize = 5012;
const ID_ED_REVERT_SECS: usize = 5013;
const ID_ED_DEBOUNCE_MS: usize = 5014;
const ID_BTN_SET_SAVE: usize = 5020;

const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
}

const COLOR_HEADER_BG: COLORREF = rgb(15, 23, 42);
const COLOR_HEADER_TEXT: COLORREF = rgb(248, 250, 252);
const COLOR_HEADER_SUB: COLORREF = rgb(203, 213, 225);
const COLOR_PAGE_BG: COLORREF = rgb(248, 250, 252);
const COLOR_FOOTER_BG: COLORREF = rgb(241, 245, 249);
const COLOR_STATUS_UP: COLORREF = rgb(34, 197, 94);
const COLOR_STATUS_ICS: COLORREF = rgb(245, 158, 11);
const COLOR_STATUS_DOWN: COLORREF = rgb(239, 68, 68);
const COLOR_STATUS_NONE: COLORREF = rgb(100, 116, 139);
const COLOR_BADGE_BG: COLORREF = rgb(30, 41, 59);
const COLOR_TEXT_MAIN: COLORREF = rgb(15, 23, 42);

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
    /// Reset (bounce) the adapter identified by GUID.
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
        /// Confirm active uplink reset.
        confirm_uplink: bool,
        /// Auto-revert timeout seconds (`0` disables).
        revert_secs: u64,
        /// Notification debounce window milliseconds.
        debounce_ms: u64,
    },
    /// Open `config.toml` in default editor.
    OpenConfig,
    /// Open logs directory.
    OpenLogs,
    /// Create a Desktop shortcut pointing directly at this executable.
    CreateDesktopShortcut,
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

struct DashboardInternals {
    hwnd: HWND,
    notify_hwnd: HWND,
    commands: Arc<GuiCommandQueue>,
    dpi: u32,
    elevated: bool,

    // GDI resources
    _font_title: GdiObjectGuard,
    font_ui: HFONT,
    _font_ui_guard: GdiObjectGuard,
    font_title: HFONT,
    font_small: HFONT,
    _font_small_guard: GdiObjectGuard,
    bg_brush: HBRUSH,
    _bg_brush_guard: GdiObjectGuard,
    footer_brush: HBRUSH,
    _footer_brush_guard: GdiObjectGuard,

    // Banner display strings
    banner_title: String,
    banner_subtitle: String,
    banner_color: COLORREF,
    footer_status: String,

    // Shared controls
    tab_ctrl: HWND,
    status_label: HWND,
    tab_index: usize,
    populating: bool,

    // Tab 0: Adapters
    tab0_controls: Vec<HWND>,
    lv_adapters: HWND,
    chk_loopback: HWND,
    cb_adapter_profile: HWND,
    visible_adapter_guids: Vec<String>,
    profile_keys: Vec<String>,

    // Tab 1: DNS Profiles
    tab1_controls: Vec<HWND>,
    lv_profiles: HWND,
    ed_prof_key: HWND,
    ed_prof_name: HWND,
    cb_prof_mode: HWND,
    ed_prof_ipv4: HWND,
    ed_prof_ipv6: HWND,
    lbl_prof_feedback: HWND,
    profile_list_keys: Vec<String>,
    cached_profiles: Vec<(String, String, DnsConfig)>,

    // Tab 2: ICS
    tab2_controls: Vec<HWND>,
    lbl_ics_status: HWND,
    cb_ics_public: HWND,
    cb_ics_private: HWND,
    btn_ics_disable: HWND,
    ics_adapter_guids: Vec<String>,

    // Tab 3: Snapshots & Settings
    tab3_controls: Vec<HWND>,
    lbl_snapshot_info: HWND,
    chk_notify_drop: HWND,
    chk_notify_up: HWND,
    chk_confirm_uplink: HWND,
    ed_revert_secs: HWND,
    ed_debounce_ms: HWND,
    lbl_settings_feedback: HWND,

    // Cached state for loopback re-filtering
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

        let win_w = 960;
        let win_h = 650;
        // SAFETY: Creates the top-level dashboard window owned by this thread.
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE::default(),
                PCWSTR::from_raw(class_name.as_ptr()),
                PCWSTR::from_raw(title.as_ptr()),
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                120,
                90,
                win_w,
                win_h,
                None,
                None,
                Some(hinstance),
                None,
            )
        }
        .context("CreateWindowExW failed for NetToggle RS dashboard")?;

        // Attach embedded icon to both taskbar (big) and caption bar (small).
        if !app_icon.0.is_null() {
            // SAFETY: Valid HWND and shared icon handle.
            unsafe {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(1)),
                    Some(LPARAM(app_icon.0 as isize)),
                );
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(0)),
                    Some(LPARAM(app_icon.0 as isize)),
                );
            }
        }

        // SAFETY: Queries monitor DPI for the newly created window.
        let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
        let scaled_w = scale(960, dpi);
        let scaled_h = scale(650, dpi);
        // SAFETY: Sizes client/window cleanly to match current monitor DPI.
        let _ = unsafe { MoveWindow(hwnd, 120, 90, scaled_w, scaled_h, false) };

        let internals = build_controls(hwnd, hinstance, notify_hwnd, commands, dpi)?;
        DASHBOARD_CELL.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(internals));
        });

        let handle = Self { hwnd };
        if show_immediately {
            handle.show_and_focus();
        }
        Ok(handle)
    }

    /// Shows, restores, and brings the dashboard window to the foreground.
    pub fn show_and_focus(&self) {
        // SAFETY: Standard window show/restore/focus calls on the owning UI thread.
        unsafe {
            let _ = ShowWindow(self.hwnd, SW_RESTORE);
            let _ = ShowWindow(self.hwnd, SW_SHOW);
            let _ = SetForegroundWindow(self.hwnd);
        }
    }

    /// Updates all tabs, header banner, and dropdowns from the latest runtime state.
    pub fn update_state(&self, state: &DashboardState<'_>) {
        DASHBOARD_CELL.with(|slot| {
            if let Some(d) = slot.borrow_mut().as_mut() {
                apply_state(d, state);
            }
        });
    }

    /// Displays an inline status/feedback message in the bottom strip and active tab.
    pub fn set_feedback(&self, text: &str) {
        DASHBOARD_CELL.with(|slot| {
            if let Some(d) = slot.borrow_mut().as_mut() {
                d.footer_status = text.to_owned();
                set_text(d.status_label, text);
                match d.tab_index {
                    1 => set_text(d.lbl_prof_feedback, text),
                    3 => set_text(d.lbl_settings_feedback, text),
                    _ => {}
                }
            }
        });
    }

    /// Destroys the dashboard window and frees its thread-local GDI resources.
    pub fn destroy(&self) {
        DASHBOARD_CELL.with(|slot| {
            drop(slot.borrow_mut().take());
        });
        // SAFETY: `self.hwnd` belongs to this thread.
        let _ = unsafe { DestroyWindow(self.hwnd) };
    }
}

fn enable_dpi_awareness() {
    // SAFETY: Best-effort call before window creation; ignored if already set by manifest.
    let _ = unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
}

fn init_common_controls() {
    let icc = INITCOMMONCONTROLSEX {
        dwSize: u32::try_from(std::mem::size_of::<INITCOMMONCONTROLSEX>()).unwrap_or(8),
        dwICC: ICC_WIN95_CLASSES | ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES,
    };
    // SAFETY: `icc` is properly initialized with its struct size.
    let _ = unsafe { InitCommonControlsEx(&icc) };
}

const fn scale(px: i32, dpi: u32) -> i32 {
    (px * dpi as i32 + 48) / 96
}

fn make_font(pt_height: i32, weight: i32, dpi: u32) -> (HFONT, GdiObjectGuard) {
    let height = -((pt_height * dpi as i32 + 36) / 72);
    let face = str_to_utf16_nul("Segoe UI", "font_face").unwrap_or_else(|_| vec![0]);
    // SAFETY: `face` is NUL-terminated; returns an owned `HFONT` stored in `GdiObjectGuard`.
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
            u32::from(DEFAULT_PITCH.0) | u32::from(FF_DONTCARE.0),
            PCWSTR::from_raw(face.as_ptr()),
        )
    };
    (font, GdiObjectGuard(HGDIOBJ(font.0)))
}

#[allow(clippy::too_many_arguments)]
fn create_ctrl(
    parent: HWND,
    hinstance: HINSTANCE,
    class: &str,
    text: &str,
    style: WINDOW_STYLE,
    ex_style: WINDOW_EX_STYLE,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: usize,
    font: HFONT,
    dpi: u32,
) -> Result<HWND> {
    let cls = str_to_utf16_nul(class, "ctrl_class")?;
    let txt = str_to_utf16_nul(text, "ctrl_text")?;
    // SAFETY: Creates a child control belonging to `parent`.
    let hwnd = unsafe {
        CreateWindowExW(
            ex_style,
            PCWSTR::from_raw(cls.as_ptr()),
            PCWSTR::from_raw(txt.as_ptr()),
            WS_CHILD | WS_VISIBLE | style,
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
    .with_context(|| format!("failed to create child control `{class}`"))?;

    // SAFETY: Assigns the shared Segoe UI font owned by `DashboardInternals`.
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
    let (font_title, _font_title) = make_font(15, FW_BOLD.0 as i32, dpi);
    let (font_ui, _font_ui_guard) = make_font(9, FW_NORMAL.0 as i32, dpi);
    let (font_small, _font_small_guard) = make_font(8, FW_NORMAL.0 as i32, dpi);
    let (font_btn_bold, _font_btn_keep) = make_font(9, FW_SEMIBOLD.0 as i32, dpi);
    // Keep bold font alive by storing in `_font_title`? Actually use `font_ui` on buttons
    // to avoid dropping `_font_btn_keep` early.
    drop(_font_btn_keep);
    let _ = font_btn_bold;

    // SAFETY: GDI brushes wrapped in RAII `GdiObjectGuard`.
    let bg_brush = unsafe { CreateSolidBrush(COLOR_PAGE_BG) };
    let _bg_brush_guard = GdiObjectGuard(HGDIOBJ(bg_brush.0));
    let footer_brush = unsafe { CreateSolidBrush(COLOR_FOOTER_BG) };
    let _footer_brush_guard = GdiObjectGuard(HGDIOBJ(footer_brush.0));

    // Header action buttons (positioned on the right of the dark slate banner)
    let _ = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Refresh",
        WINDOW_STYLE(BS_PUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        604,
        24,
        90,
        30,
        ID_BTN_HDR_REFRESH,
        font_ui,
        dpi,
    )?;
    let _ = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Flush DNS",
        WINDOW_STYLE(BS_PUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        702,
        24,
        98,
        30,
        ID_BTN_HDR_FLUSH,
        font_ui,
        dpi,
    )?;
    let _ = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Restore Snapshot",
        WINDOW_STYLE(BS_PUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        808,
        24,
        124,
        30,
        ID_BTN_HDR_RESTORE,
        font_ui,
        dpi,
    )?;

    // Main tab strip
    let tab_ctrl = create_ctrl(
        hwnd,
        hinstance,
        "SysTabControl32",
        "",
        WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        16,
        90,
        916,
        30,
        ID_TAB_MAIN,
        font_ui,
        dpi,
    )?;
    for (idx, label) in [
        "Network Adapters",
        "DNS Profiles",
        "Internet Sharing (ICS)",
        "Snapshots & Settings",
    ]
    .iter()
    .enumerate()
    {
        insert_tab(tab_ctrl, idx, label);
    }

    // --- Tab 0: Network Adapters ---
    let mut tab0_controls = Vec::new();
    let lv_adapters = create_ctrl(
        hwnd,
        hinstance,
        "SysListView32",
        "",
        WINDOW_STYLE(LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS) | WS_BORDER | WS_TABSTOP,
        WS_EX_CLIENTEDGE,
        16,
        132,
        916,
        372,
        ID_LV_ADAPTERS,
        font_ui,
        dpi,
    )?;
    configure_listview(
        lv_adapters,
        &[
            ("Adapter", scale(125, dpi)),
            ("Status", scale(75, dpi)),
            ("Speed", scale(85, dpi)),
            ("IPv4", scale(115, dpi)),
            ("IPv6", scale(140, dpi)),
            ("Gateway", scale(110, dpi)),
            ("Active DNS", scale(155, dpi)),
            ("DNS Mode", scale(95, dpi)),
        ],
    );
    tab0_controls.push(lv_adapters);

    let chk_loopback = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Show loopback adapters",
        WINDOW_STYLE(BS_AUTOCHECKBOX as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        16,
        516,
        190,
        24,
        ID_CHK_LOOPBACK,
        font_ui,
        dpi,
    )?;
    tab0_controls.push(chk_loopback);

    let lbl_dns_pick = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "DNS Profile:",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        230,
        520,
        78,
        22,
        0,
        font_ui,
        dpi,
    )?;
    tab0_controls.push(lbl_dns_pick);

    let cb_adapter_profile = create_ctrl(
        hwnd,
        hinstance,
        "COMBOBOX",
        "",
        WINDOW_STYLE((CBS_DROPDOWNLIST | CBS_HASSTRINGS) as u32) | WS_VSCROLL | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        312,
        515,
        230,
        220,
        ID_CB_ADAPTER_PROFILE,
        font_ui,
        dpi,
    )?;
    tab0_controls.push(cb_adapter_profile);

    let btn_apply = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Apply DNS",
        WINDOW_STYLE(BS_DEFPUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        556,
        513,
        112,
        30,
        ID_BTN_ADAPTER_APPLY,
        font_ui,
        dpi,
    )?;
    tab0_controls.push(btn_apply);

    let btn_reset = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Reset Adapter",
        WINDOW_STYLE(BS_PUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        678,
        513,
        120,
        30,
        ID_BTN_ADAPTER_RESET,
        font_ui,
        dpi,
    )?;
    tab0_controls.push(btn_reset);

    let btn_refresh = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Refresh List",
        WINDOW_STYLE(BS_PUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        808,
        513,
        124,
        30,
        ID_BTN_ADAPTER_REFRESH,
        font_ui,
        dpi,
    )?;
    tab0_controls.push(btn_refresh);

    let lbl_tab0_hint = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "Tip: Select an adapter above to switch DNS or reset it. Standard users are prompted for UAC only when changing settings.",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        16,
        554,
        900,
        20,
        0,
        font_small,
        dpi,
    )?;
    tab0_controls.push(lbl_tab0_hint);

    // --- Tab 1: DNS Profiles (Add / Edit / Remove) ---
    let mut tab1_controls = Vec::new();
    let lv_profiles = create_ctrl(
        hwnd,
        hinstance,
        "SysListView32",
        "",
        WINDOW_STYLE(LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS) | WS_BORDER | WS_TABSTOP,
        WS_EX_CLIENTEDGE,
        16,
        132,
        916,
        186,
        ID_LV_PROFILES,
        font_ui,
        dpi,
    )?;
    configure_listview(
        lv_profiles,
        &[
            ("Key", scale(130, dpi)),
            ("Display Name", scale(205, dpi)),
            ("Mode", scale(75, dpi)),
            ("IPv4 Servers", scale(215, dpi)),
            ("IPv6 Servers", scale(275, dpi)),
        ],
    );
    tab1_controls.push(lv_profiles);

    let lbl_quick = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "Quick-fill:",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        16,
        334,
        70,
        22,
        0,
        font_ui,
        dpi,
    )?;
    tab1_controls.push(lbl_quick);

    for (i, (id, label)) in [
        (ID_BTN_PRESET_ADGUARD, "AdGuard Ads"),
        (ID_BTN_PRESET_ADGUARD_FAM, "AdGuard Family"),
        (ID_BTN_PRESET_CLOUDFLARE, "Cloudflare"),
        (ID_BTN_PRESET_QUAD9, "Quad9"),
        (ID_BTN_PRESET_GOOGLE, "Google"),
    ]
    .iter()
    .enumerate()
    {
        let btn = create_ctrl(
            hwnd,
            hinstance,
            "BUTTON",
            label,
            WINDOW_STYLE(BS_PUSHBUTTON as u32) | WS_TABSTOP,
            WINDOW_EX_STYLE::default(),
            92 + (i as i32) * 116,
            329,
            108,
            26,
            *id,
            font_small,
            dpi,
        )?;
        tab1_controls.push(btn);
    }

    let lbl_key = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "Profile Key (a-z, 0-9, -):",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        16,
        372,
        160,
        20,
        0,
        font_ui,
        dpi,
    )?;
    let ed_prof_key = create_ctrl(
        hwnd,
        hinstance,
        "EDIT",
        "",
        WINDOW_STYLE(ES_AUTOHSCROLL as u32) | WS_TABSTOP,
        WS_EX_CLIENTEDGE,
        180,
        368,
        210,
        26,
        ID_ED_PROF_KEY,
        font_ui,
        dpi,
    )?;
    let lbl_name = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "Display Name:",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        412,
        372,
        100,
        20,
        0,
        font_ui,
        dpi,
    )?;
    let ed_prof_name = create_ctrl(
        hwnd,
        hinstance,
        "EDIT",
        "",
        WINDOW_STYLE(ES_AUTOHSCROLL as u32) | WS_TABSTOP,
        WS_EX_CLIENTEDGE,
        516,
        368,
        236,
        26,
        ID_ED_PROF_NAME,
        font_ui,
        dpi,
    )?;
    let lbl_mode = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "Mode:",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        768,
        372,
        46,
        20,
        0,
        font_ui,
        dpi,
    )?;
    let cb_prof_mode = create_ctrl(
        hwnd,
        hinstance,
        "COMBOBOX",
        "",
        WINDOW_STYLE((CBS_DROPDOWNLIST | CBS_HASSTRINGS) as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        818,
        368,
        114,
        120,
        ID_CB_PROF_MODE,
        font_ui,
        dpi,
    )?;
    add_combo_item(cb_prof_mode, "Static");
    add_combo_item(cb_prof_mode, "DHCP");
    set_combo_sel(cb_prof_mode, 0);

    let lbl_v4 = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "IPv4 Servers (comma-sep):",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        16,
        412,
        160,
        20,
        0,
        font_ui,
        dpi,
    )?;
    let ed_prof_ipv4 = create_ctrl(
        hwnd,
        hinstance,
        "EDIT",
        "",
        WINDOW_STYLE(ES_AUTOHSCROLL as u32) | WS_TABSTOP,
        WS_EX_CLIENTEDGE,
        180,
        408,
        752,
        26,
        ID_ED_PROF_IPV4,
        font_ui,
        dpi,
    )?;

    let lbl_v6 = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "IPv6 Servers (optional):",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        16,
        452,
        160,
        20,
        0,
        font_ui,
        dpi,
    )?;
    let ed_prof_ipv6 = create_ctrl(
        hwnd,
        hinstance,
        "EDIT",
        "",
        WINDOW_STYLE(ES_AUTOHSCROLL as u32) | WS_TABSTOP,
        WS_EX_CLIENTEDGE,
        180,
        448,
        752,
        26,
        ID_ED_PROF_IPV6,
        font_ui,
        dpi,
    )?;

    let btn_prof_save = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Save Profile",
        WINDOW_STYLE(BS_DEFPUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        16,
        494,
        130,
        32,
        ID_BTN_PROF_SAVE,
        font_ui,
        dpi,
    )?;
    let btn_prof_new = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "New / Clear",
        WINDOW_STYLE(BS_PUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        158,
        494,
        120,
        32,
        ID_BTN_PROF_NEW,
        font_ui,
        dpi,
    )?;
    let btn_prof_del = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Delete Selected",
        WINDOW_STYLE(BS_PUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        290,
        494,
        136,
        32,
        ID_BTN_PROF_DELETE,
        font_ui,
        dpi,
    )?;
    let btn_prof_apply = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Apply to Selected Adapter",
        WINDOW_STYLE(BS_PUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        438,
        494,
        196,
        32,
        ID_BTN_PROF_APPLY,
        font_ui,
        dpi,
    )?;
    let lbl_prof_feedback = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "Select a profile above to edit or delete, or enter a new key to add one.",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        16,
        540,
        916,
        24,
        0,
        font_small,
        dpi,
    )?;
    tab1_controls.extend([
        lbl_key,
        ed_prof_key,
        lbl_name,
        ed_prof_name,
        lbl_mode,
        cb_prof_mode,
        lbl_v4,
        ed_prof_ipv4,
        lbl_v6,
        ed_prof_ipv6,
        btn_prof_save,
        btn_prof_new,
        btn_prof_del,
        btn_prof_apply,
        lbl_prof_feedback,
    ]);

    // --- Tab 2: Internet Sharing (ICS) ---
    let mut tab2_controls = Vec::new();
    let lbl_ics_status = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "ICS Status: Loading...",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        24,
        152,
        896,
        30,
        0,
        font_ui,
        dpi,
    )?;
    let lbl_pub = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "Public Adapter (Internet source):",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        24,
        204,
        240,
        22,
        0,
        font_ui,
        dpi,
    )?;
    let cb_ics_public = create_ctrl(
        hwnd,
        hinstance,
        "COMBOBOX",
        "",
        WINDOW_STYLE((CBS_DROPDOWNLIST | CBS_HASSTRINGS) as u32) | WS_VSCROLL | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        270,
        198,
        380,
        220,
        ID_CB_ICS_PUBLIC,
        font_ui,
        dpi,
    )?;
    let lbl_priv = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "Private Adapter (Share connection to):",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        24,
        250,
        240,
        22,
        0,
        font_ui,
        dpi,
    )?;
    let cb_ics_private = create_ctrl(
        hwnd,
        hinstance,
        "COMBOBOX",
        "",
        WINDOW_STYLE((CBS_DROPDOWNLIST | CBS_HASSTRINGS) as u32) | WS_VSCROLL | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        270,
        244,
        380,
        220,
        ID_CB_ICS_PRIVATE,
        font_ui,
        dpi,
    )?;
    let btn_ics_enable = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Enable Sharing",
        WINDOW_STYLE(BS_DEFPUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        270,
        300,
        146,
        32,
        ID_BTN_ICS_ENABLE,
        font_ui,
        dpi,
    )?;
    let btn_ics_disable = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Disable ICS",
        WINDOW_STYLE(BS_PUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        428,
        300,
        130,
        32,
        ID_BTN_ICS_DISABLE,
        font_ui,
        dpi,
    )?;
    let lbl_ics_note = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "Note: ICS requires at least two distinct adapters and the Windows `SharedAccess` service. If the second adapter fails to enable, NetToggle RS automatically rolls back the first adapter.",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        24,
        360,
        880,
        46,
        0,
        font_small,
        dpi,
    )?;
    tab2_controls.extend([
        lbl_ics_status,
        lbl_pub,
        cb_ics_public,
        lbl_priv,
        cb_ics_private,
        btn_ics_enable,
        btn_ics_disable,
        lbl_ics_note,
    ]);

    // --- Tab 3: Snapshots & Settings ---
    let mut tab3_controls = Vec::new();
    let lbl_snapshot_info = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "Last snapshot: None recorded yet.",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        24,
        150,
        880,
        48,
        0,
        font_ui,
        dpi,
    )?;
    let btn_set_restore = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Restore Last Snapshot",
        WINDOW_STYLE(BS_DEFPUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        24,
        208,
        180,
        32,
        ID_BTN_SET_RESTORE,
        font_ui,
        dpi,
    )?;
    let btn_set_cfg = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Open Config File",
        WINDOW_STYLE(BS_PUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        216,
        208,
        150,
        32,
        ID_BTN_SET_OPEN_CFG,
        font_ui,
        dpi,
    )?;
    let btn_set_logs = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Open Logs Folder",
        WINDOW_STYLE(BS_PUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        378,
        208,
        150,
        32,
        ID_BTN_SET_OPEN_LOGS,
        font_ui,
        dpi,
    )?;
    let btn_set_shortcut = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Create Desktop Shortcut",
        WINDOW_STYLE(BS_PUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        540,
        208,
        190,
        32,
        ID_BTN_SET_SHORTCUT,
        font_ui,
        dpi,
    )?;

    let chk_notify_drop = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Show notification when a network link drops",
        WINDOW_STYLE(BS_AUTOCHECKBOX as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        24,
        276,
        360,
        24,
        ID_CHK_NOTIFY_DROP,
        font_ui,
        dpi,
    )?;
    let chk_notify_up = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Show notification when a network link recovers",
        WINDOW_STYLE(BS_AUTOCHECKBOX as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        24,
        308,
        360,
        24,
        ID_CHK_NOTIFY_UP,
        font_ui,
        dpi,
    )?;
    let chk_confirm_uplink = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Ask for confirmation before resetting the active uplink adapter",
        WINDOW_STYLE(BS_AUTOCHECKBOX as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        24,
        340,
        460,
        24,
        ID_CHK_CONFIRM_UPLINK,
        font_ui,
        dpi,
    )?;
    let lbl_rev = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "Auto-revert timeout (seconds, 0 = off):",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        24,
        384,
        260,
        22,
        0,
        font_ui,
        dpi,
    )?;
    let ed_revert_secs = create_ctrl(
        hwnd,
        hinstance,
        "EDIT",
        "15",
        WINDOW_STYLE((ES_AUTOHSCROLL | ES_NUMBER) as u32) | WS_TABSTOP,
        WS_EX_CLIENTEDGE,
        294,
        380,
        90,
        26,
        ID_ED_REVERT_SECS,
        font_ui,
        dpi,
    )?;
    let lbl_deb = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "Notification debounce (ms, 50-5000):",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        24,
        422,
        260,
        22,
        0,
        font_ui,
        dpi,
    )?;
    let ed_debounce_ms = create_ctrl(
        hwnd,
        hinstance,
        "EDIT",
        "350",
        WINDOW_STYLE((ES_AUTOHSCROLL | ES_NUMBER) as u32) | WS_TABSTOP,
        WS_EX_CLIENTEDGE,
        294,
        418,
        90,
        26,
        ID_ED_DEBOUNCE_MS,
        font_ui,
        dpi,
    )?;
    let btn_set_save = create_ctrl(
        hwnd,
        hinstance,
        "BUTTON",
        "Save Settings",
        WINDOW_STYLE(BS_DEFPUSHBUTTON as u32) | WS_TABSTOP,
        WINDOW_EX_STYLE::default(),
        24,
        466,
        140,
        32,
        ID_BTN_SET_SAVE,
        font_ui,
        dpi,
    )?;
    let lbl_settings_feedback = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        180,
        472,
        700,
        24,
        0,
        font_small,
        dpi,
    )?;
    tab3_controls.extend([
        lbl_snapshot_info,
        btn_set_restore,
        btn_set_cfg,
        btn_set_logs,
        btn_set_shortcut,
        chk_notify_drop,
        chk_notify_up,
        chk_confirm_uplink,
        lbl_rev,
        ed_revert_secs,
        lbl_deb,
        ed_debounce_ms,
        btn_set_save,
        lbl_settings_feedback,
    ]);

    // Bottom status bar text
    let status_label = create_ctrl(
        hwnd,
        hinstance,
        "STATIC",
        "Ready. Closing this window hides NetToggle RS to the system tray.",
        WINDOW_STYLE::default(),
        WINDOW_EX_STYLE::default(),
        16,
        584,
        916,
        22,
        0,
        font_small,
        dpi,
    )?;

    let mut internals = DashboardInternals {
        hwnd,
        notify_hwnd,
        commands,
        dpi,
        elevated: is_process_elevated(),
        _font_title,
        font_ui,
        _font_ui_guard,
        font_title,
        font_small,
        _font_small_guard,
        bg_brush,
        _bg_brush_guard,
        footer_brush,
        _footer_brush_guard,
        banner_title: "NetToggle RS".to_owned(),
        banner_subtitle: "Scanning network adapters...".to_owned(),
        banner_color: COLOR_STATUS_NONE,
        footer_status: "Ready. Closing this window hides NetToggle RS to the system tray."
            .to_owned(),
        tab_ctrl,
        status_label,
        tab_index: 0,
        populating: false,
        tab0_controls,
        lv_adapters,
        chk_loopback,
        cb_adapter_profile,
        visible_adapter_guids: Vec::new(),
        profile_keys: Vec::new(),
        tab1_controls,
        lv_profiles,
        ed_prof_key,
        ed_prof_name,
        cb_prof_mode,
        ed_prof_ipv4,
        ed_prof_ipv6,
        lbl_prof_feedback,
        profile_list_keys: Vec::new(),
        cached_profiles: Vec::new(),
        tab2_controls,
        lbl_ics_status,
        cb_ics_public,
        cb_ics_private,
        btn_ics_disable,
        ics_adapter_guids: Vec::new(),
        tab3_controls,
        lbl_snapshot_info,
        chk_notify_drop,
        chk_notify_up,
        chk_confirm_uplink,
        ed_revert_secs,
        ed_debounce_ms,
        lbl_settings_feedback,
        cached_adapters: Vec::new(),
        cached_dns: Vec::new(),
    };
    switch_tab(&mut internals, 0);
    Ok(internals)
}

fn switch_tab(d: &mut DashboardInternals, index: usize) {
    d.tab_index = index;
    // SAFETY: Updates selected tab header cleanly.
    unsafe {
        let _ = SendMessageW(
            d.tab_ctrl,
            TCM_SETCURSEL,
            Some(WPARAM(index)),
            Some(LPARAM(0)),
        );
    }
    let groups = [
        &d.tab0_controls,
        &d.tab1_controls,
        &d.tab2_controls,
        &d.tab3_controls,
    ];
    for (gi, group) in groups.iter().enumerate() {
        let cmd = if gi == index { SW_SHOW } else { SW_HIDE };
        for &ctrl in *group {
            // SAFETY: Shows active tab controls and hides inactive tab controls.
            unsafe {
                let _ = ShowWindow(ctrl, cmd);
            }
        }
    }
}

fn apply_state(d: &mut DashboardInternals, state: &DashboardState<'_>) {
    d.populating = true;
    d.cached_adapters = state.adapters.to_vec();
    d.cached_dns = state.dns_configs.to_vec();

    let primary = select_primary_adapter(state.adapters);
    let ics_active = state.ics.public_adapter().is_some() || state.ics.private_adapter().is_some();

    d.banner_color = match primary {
        None => COLOR_STATUS_NONE,
        Some(p) if ics_active && p.status.is_up() => COLOR_STATUS_ICS,
        Some(p) if p.status.is_up() => COLOR_STATUS_UP,
        Some(_) => COLOR_STATUS_DOWN,
    };
    d.banner_subtitle = match primary {
        Some(p) => {
            let dns_label = find_dns_cfg(state.dns_configs, &p.id.guid)
                .map(format_dns_mode_short)
                .unwrap_or_else(|| "Unknown".to_owned());
            let speed = format_link_speed(p.link_speed_bps());
            let ics_tag = if ics_active { "  •  ICS Active" } else { "" };
            format!(
                "{}  •  {} ({speed})  •  DNS: {dns_label}{ics_tag}",
                p.friendly_name, p.status
            )
        }
        None => "No network adapters detected".to_owned(),
    };

    // Header repaint
    // SAFETY: Requests repaint of the top banner region.
    unsafe {
        let _ = InvalidateRect(Some(d.hwnd), None, true);
    }

    // Tab 0: Adapters table + profile dropdown
    populate_adapters_listview(d);
    let prev_profile_key = get_combo_sel(d.cb_adapter_profile)
        .and_then(|idx| d.profile_keys.get(idx))
        .cloned();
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

    // Tab 1: DNS Profiles table
    clear_listview(d.lv_profiles);
    d.profile_list_keys.clear();
    d.cached_profiles.clear();
    for (row, (key, spec)) in state.config.profiles.iter().enumerate() {
        let (mode, v4, v6) = match &spec.config {
            DnsConfig::Dhcp => ("DHCP", "-".to_owned(), "-".to_owned()),
            DnsConfig::Static { ipv4, ipv6 } => ("Static", join_or_dash(ipv4), join_or_dash(ipv6)),
        };
        insert_listview_row(
            d.lv_profiles,
            row,
            &[key, &spec.display_name, mode, &v4, &v6],
        );
        d.profile_list_keys.push(key.clone());
        d.cached_profiles
            .push((key.clone(), spec.display_name.clone(), spec.config.clone()));
    }

    // Tab 2: ICS status & dropdowns
    let pub_text = state
        .ics
        .public_adapter()
        .map(|e| format!("{} ({})", e.friendly_name, e.adapter_id.guid))
        .unwrap_or_else(|| "None".to_owned());
    let priv_text = state
        .ics
        .private_adapter()
        .map(|e| format!("{} ({})", e.friendly_name, e.adapter_id.guid))
        .unwrap_or_else(|| "None".to_owned());
    let svc_label = if state.ics.service_available {
        "Available"
    } else {
        "Unavailable / Access restricted"
    };
    set_text(
        d.lbl_ics_status,
        &format!("ICS Service: {svc_label}   •   Public: {pub_text}   →   Private: {priv_text}"),
    );
    // SAFETY: Enables/disables the Disable ICS button based on live state.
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
        if d.ics_adapter_guids.len() >= 2 {
            set_combo_sel(d.cb_ics_private, 1);
        } else {
            set_combo_sel(d.cb_ics_private, 0);
        }
    }

    // Tab 3: Snapshot & Settings
    let snap_text = match state.last_snapshot {
        Some(snap) => format!(
            "Last snapshot: {}  (reason: {}, {} adapter(s), saved at unix {})",
            state.snapshot_path.display(),
            snap.reason,
            snap.adapters.len(),
            snap.created_at_unix_secs
        ),
        None => format!(
            "No snapshot saved yet. Config file: {}",
            state.config_path.display()
        ),
    };
    set_text(d.lbl_snapshot_info, &snap_text);
    set_checkbox(d.chk_notify_drop, state.config.general.notify_on_link_drop);
    set_checkbox(d.chk_notify_up, state.config.general.notify_on_link_up);
    set_checkbox(
        d.chk_confirm_uplink,
        state.config.general.confirm_active_uplink_reset,
    );
    set_text(
        d.ed_revert_secs,
        &state.config.general.reset_revert_timeout_secs.to_string(),
    );
    set_text(
        d.ed_debounce_ms,
        &state.config.general.debounce_ms.to_string(),
    );

    d.populating = false;
}

fn populate_adapters_listview(d: &mut DashboardInternals) {
    let show_loopback = get_checkbox(d.chk_loopback);
    let prev_guid = get_listview_sel(d.lv_adapters)
        .and_then(|idx| d.visible_adapter_guids.get(idx))
        .cloned();

    clear_listview(d.lv_adapters);
    d.visible_adapter_guids.clear();

    for adapter in d
        .cached_adapters
        .iter()
        .filter(|a| show_loopback || !a.is_loopback())
    {
        let row = d.visible_adapter_guids.len();
        let name = if adapter.has_default_route {
            format!("{} *", adapter.friendly_name)
        } else {
            adapter.friendly_name.clone()
        };
        let speed = format_link_speed(adapter.link_speed_bps());
        let v4 = join_or_dash(&adapter.ipv4_addresses);
        let v6 = join_or_dash(&adapter.ipv6_addresses);
        let gw = join_or_dash(&adapter.default_gateways);
        let dns = join_or_dash(&adapter.dns_servers);
        let mode = find_dns_cfg(&d.cached_dns, &adapter.id.guid)
            .map(format_dns_mode_short)
            .unwrap_or_else(|| "-".to_owned());

        insert_listview_row(
            d.lv_adapters,
            row,
            &[
                &name,
                &adapter.status.to_string(),
                &speed,
                &v4,
                &v6,
                &gw,
                &dns,
                &mode,
            ],
        );
        d.visible_adapter_guids.push(adapter.id.guid.clone());
    }

    let _ = prev_guid;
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
        "-".to_owned()
    } else {
        items
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn load_selected_profile_into_form(d: &mut DashboardInternals) {
    let Some(idx) = get_listview_sel(d.lv_profiles) else {
        return;
    };
    let Some((key, name, cfg)) = d.cached_profiles.get(idx).cloned() else {
        return;
    };
    set_text(d.ed_prof_key, &key);
    set_text(d.ed_prof_name, &name);
    match cfg {
        DnsConfig::Dhcp => {
            set_combo_sel(d.cb_prof_mode, 1);
            set_text(d.ed_prof_ipv4, "");
            set_text(d.ed_prof_ipv6, "");
            set_ip_fields_enabled(d, false);
        }
        DnsConfig::Static { ipv4, ipv6 } => {
            set_combo_sel(d.cb_prof_mode, 0);
            set_text(d.ed_prof_ipv4, &join_csv(&ipv4));
            set_text(d.ed_prof_ipv6, &join_csv(&ipv6));
            set_ip_fields_enabled(d, true);
        }
    }
}

fn fill_preset(d: &DashboardInternals, key: &str, name: &str, ipv4: &str, ipv6: &str) {
    set_text(d.ed_prof_key, key);
    set_text(d.ed_prof_name, name);
    set_combo_sel(d.cb_prof_mode, 0);
    set_text(d.ed_prof_ipv4, ipv4);
    set_text(d.ed_prof_ipv6, ipv6);
    set_ip_fields_enabled(d, true);
    set_text(
        d.lbl_prof_feedback,
        &format!("Loaded `{name}` preset into form — click Save Profile to add it."),
    );
}

fn set_ip_fields_enabled(d: &DashboardInternals, enabled: bool) {
    // SAFETY: Standard Win32 enable/disable on child edit controls.
    unsafe {
        let _ = EnableWindow(d.ed_prof_ipv4, enabled);
        let _ = EnableWindow(d.ed_prof_ipv6, enabled);
    }
}

fn join_csv<T: ToString>(items: &[T]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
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

unsafe extern "system" fn dashboard_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_PAINT => {
            DASHBOARD_CELL.with(|slot| {
                if let Ok(guard) = slot.try_borrow()
                    && let Some(d) = guard.as_ref()
                {
                    paint_window(hwnd, d);
                }
            });
            LRESULT(0)
        }
        WM_CTLCOLORSTATIC => {
            let mut brush_val = 0isize;
            DASHBOARD_CELL.with(|slot| {
                if let Ok(guard) = slot.try_borrow()
                    && let Some(d) = guard.as_ref()
                {
                    // SAFETY: `wparam` carries the control's `HDC` during `WM_CTLCOLORSTATIC`.
                    let hdc = HDC(wparam.0 as *mut std::ffi::c_void);
                    unsafe {
                        SetBkMode(hdc, TRANSPARENT);
                        SetTextColor(hdc, COLOR_TEXT_MAIN);
                    }
                    brush_val = d.bg_brush.0 as isize;
                }
            });
            LRESULT(brush_val)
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
        WM_NOTIFY => {
            let hdr_ptr = lparam.0 as *const NMHDR;
            if !hdr_ptr.is_null() {
                // SAFETY: `WM_NOTIFY` guarantees `lparam` points to a valid `NMHDR`.
                let hdr = unsafe { &*hdr_ptr };
                if (hdr.idFrom == ID_TAB_MAIN && hdr.code == TCN_SELCHANGE)
                    || (hdr.idFrom == ID_LV_PROFILES && hdr.code == LVN_ITEMCHANGED)
                {
                    DASHBOARD_CELL.with(|slot| {
                        // Use `try_borrow_mut` because synchronous `SendMessageW` calls inside
                        // `apply_state` can emit `WM_NOTIFY` re-entrantly on the same thread.
                        if let Ok(mut guard) = slot.try_borrow_mut()
                            && let Some(d) = guard.as_mut()
                            && !d.populating
                        {
                            if hdr.idFrom == ID_TAB_MAIN && hdr.code == TCN_SELCHANGE {
                                // SAFETY: Reads active tab index from `SysTabControl32`.
                                let sel = unsafe {
                                    SendMessageW(
                                        d.tab_ctrl,
                                        TCM_GETCURSEL,
                                        Some(WPARAM(0)),
                                        Some(LPARAM(0)),
                                    )
                                }
                                .0 as usize;
                                switch_tab(d, sel);
                            } else if hdr.idFrom == ID_LV_PROFILES && hdr.code == LVN_ITEMCHANGED {
                                load_selected_profile_into_form(d);
                            }
                        }
                    });
                }
            }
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

fn handle_command(d: &mut DashboardInternals, id: usize, notify_code: u32) {
    match id {
        ID_BTN_HDR_REFRESH | ID_BTN_ADAPTER_REFRESH => emit(d, GuiCommand::Refresh),
        ID_BTN_HDR_FLUSH => emit(d, GuiCommand::FlushDns),
        ID_BTN_HDR_RESTORE | ID_BTN_SET_RESTORE => emit(d, GuiCommand::RestoreSnapshot),
        ID_CHK_LOOPBACK => {
            d.populating = true;
            populate_adapters_listview(d);
            d.populating = false;
        }
        ID_BTN_ADAPTER_APPLY => {
            let Some(sel) = get_listview_sel(d.lv_adapters) else {
                set_text(d.status_label, "Select a network adapter first.");
                return;
            };
            let Some(guid) = d.visible_adapter_guids.get(sel).cloned() else {
                return;
            };
            let Some(prof_idx) = get_combo_sel(d.cb_adapter_profile) else {
                set_text(d.status_label, "Select a DNS profile first.");
                return;
            };
            let Some(profile) = d.profile_keys.get(prof_idx).cloned() else {
                return;
            };
            emit(d, GuiCommand::ApplyDns { guid, profile });
        }
        ID_BTN_ADAPTER_RESET => {
            let Some(sel) = get_listview_sel(d.lv_adapters) else {
                set_text(d.status_label, "Select a network adapter first.");
                return;
            };
            let Some(guid) = d.visible_adapter_guids.get(sel).cloned() else {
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
        ),
        ID_BTN_PRESET_ADGUARD_FAM => fill_preset(
            d,
            "adguard-family",
            "AdGuard Family Protection",
            "94.140.14.15, 94.140.15.16",
            "2a10:50c0::bad1:ff, 2a10:50c0::bad2:ff",
        ),
        ID_BTN_PRESET_CLOUDFLARE => fill_preset(
            d,
            "cloudflare",
            "Cloudflare (1.1.1.1)",
            "1.1.1.1, 1.0.0.1",
            "2606:4700:4700::1111, 2606:4700:4700::1001",
        ),
        ID_BTN_PRESET_QUAD9 => fill_preset(
            d,
            "quad9",
            "Quad9 Filtered (9.9.9.9)",
            "9.9.9.9, 149.112.112.112",
            "2620:fe::fe, 2620:fe::9",
        ),
        ID_BTN_PRESET_GOOGLE => fill_preset(
            d,
            "google",
            "Google Public DNS (8.8.8.8)",
            "8.8.8.8, 8.8.4.4",
            "2001:4860:4860::8888, 2001:4860:4860::8844",
        ),
        ID_BTN_PROF_NEW => {
            set_text(d.ed_prof_key, "");
            set_text(d.ed_prof_name, "");
            set_combo_sel(d.cb_prof_mode, 0);
            set_text(d.ed_prof_ipv4, "");
            set_text(d.ed_prof_ipv6, "");
            set_ip_fields_enabled(d, true);
            set_text(
                d.lbl_prof_feedback,
                "Enter a new profile key, name, and DNS servers.",
            );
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
            // Validate quickly on UI before persisting via TrayRuntime.
            if let Err(err) = validate_profile_inputs(&key, mode, &ipv4, &ipv6) {
                set_text(d.lbl_prof_feedback, &err);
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
                },
            );
        }
        ID_BTN_PROF_DELETE => {
            let key = get_listview_sel(d.lv_profiles)
                .and_then(|idx| d.profile_list_keys.get(idx))
                .cloned()
                .unwrap_or_else(|| get_text(d.ed_prof_key));
            if key.trim().is_empty() {
                set_text(d.lbl_prof_feedback, "Select a DNS profile to delete.");
                return;
            }
            if confirm_box(
                d.hwnd,
                "Delete DNS Profile",
                &format!("Delete DNS profile `{}` from config.toml?", key.trim()),
            ) {
                emit(d, GuiCommand::DeleteProfile { key });
            }
        }
        ID_BTN_PROF_APPLY => {
            let profile = get_listview_sel(d.lv_profiles)
                .and_then(|idx| d.profile_list_keys.get(idx))
                .cloned()
                .unwrap_or_else(|| get_text(d.ed_prof_key));
            let guid = get_listview_sel(d.lv_adapters)
                .and_then(|idx| d.visible_adapter_guids.get(idx))
                .cloned()
                .or_else(|| select_primary_adapter(&d.cached_adapters).map(|a| a.id.guid.clone()));
            match guid {
                Some(g) if !profile.trim().is_empty() => {
                    emit(
                        d,
                        GuiCommand::ApplyDns {
                            guid: g,
                            profile: profile.trim().to_ascii_lowercase(),
                        },
                    );
                }
                _ => {
                    set_text(
                        d.lbl_prof_feedback,
                        "Select a profile (and adapter) before applying.",
                    );
                }
            }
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
                    set_text(
                        d.status_label,
                        "Public and private ICS adapters must be different.",
                    );
                }
                _ => set_text(
                    d.status_label,
                    "At least two adapters are required for ICS.",
                ),
            }
        }
        ID_BTN_ICS_DISABLE => emit(d, GuiCommand::DisableIcs),
        ID_BTN_SET_OPEN_CFG => emit(d, GuiCommand::OpenConfig),
        ID_BTN_SET_OPEN_LOGS => emit(d, GuiCommand::OpenLogs),
        ID_BTN_SET_SHORTCUT => emit(d, GuiCommand::CreateDesktopShortcut),
        ID_BTN_SET_SAVE => {
            let revert_secs = get_text(d.ed_revert_secs)
                .trim()
                .parse::<u64>()
                .unwrap_or(15);
            let debounce_ms = get_text(d.ed_debounce_ms)
                .trim()
                .parse::<u64>()
                .unwrap_or(350);
            emit(
                d,
                GuiCommand::SaveSettings {
                    notify_drop: get_checkbox(d.chk_notify_drop),
                    notify_up: get_checkbox(d.chk_notify_up),
                    confirm_uplink: get_checkbox(d.chk_confirm_uplink),
                    revert_secs,
                    debounce_ms,
                },
            );
        }
        _ => {}
    }
}

/// Validates profile editor fields before sending [`GuiCommand::SaveProfile`].
pub fn validate_profile_inputs(
    key: &str,
    mode: &str,
    ipv4_raw: &str,
    ipv6_raw: &str,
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
    Ok(())
}

fn paint_window(hwnd: HWND, d: &DashboardInternals) {
    let mut ps = PAINTSTRUCT::default();
    // SAFETY: Paired with `EndPaint` below.
    let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
    let mut client = RECT::default();
    // SAFETY: Reads client bounds of `hwnd`.
    let _ = unsafe { GetClientRect(hwnd, &mut client) };
    let header_h = scale(78, d.dpi);
    let footer_top = scale(574, d.dpi);

    // Background fill
    // SAFETY: Valid `HDC`, `RECT`, and `HBRUSH`.
    unsafe {
        FillRect(hdc, &client, d.bg_brush);
    }

    // Header dark slate banner
    let header_rc = RECT {
        left: 0,
        top: 0,
        right: client.right,
        bottom: header_h,
    };
    let header_brush = unsafe { CreateSolidBrush(COLOR_HEADER_BG) };
    let _hb = GdiObjectGuard(HGDIOBJ(header_brush.0));
    unsafe {
        FillRect(hdc, &header_rc, header_brush);
    }

    // Footer tint
    if client.bottom > footer_top {
        let footer_rc = RECT {
            left: 0,
            top: footer_top,
            right: client.right,
            bottom: client.bottom,
        };
        unsafe {
            FillRect(hdc, &footer_rc, d.footer_brush);
        }
    }

    // Privilege badge pill in header
    let badge_rc = RECT {
        left: scale(172, d.dpi),
        top: scale(18, d.dpi),
        right: scale(340, d.dpi),
        bottom: scale(38, d.dpi),
    };
    let badge_brush = unsafe { CreateSolidBrush(COLOR_BADGE_BG) };
    let _bb = GdiObjectGuard(HGDIOBJ(badge_brush.0));
    let badge_pen = unsafe { CreatePen(PS_SOLID, 1, rgb(51, 65, 85)) };
    let _bp = GdiObjectGuard(HGDIOBJ(badge_pen.0));
    unsafe {
        let old_b = SelectObject(hdc, HGDIOBJ(badge_brush.0));
        let old_p = SelectObject(hdc, HGDIOBJ(badge_pen.0));
        let _ = RoundRect(
            hdc,
            badge_rc.left,
            badge_rc.top,
            badge_rc.right,
            badge_rc.bottom,
            scale(10, d.dpi),
            scale(10, d.dpi),
        );
        SelectObject(hdc, old_b);
        SelectObject(hdc, old_p);
    }

    // Live status dot
    let dot_brush = unsafe { CreateSolidBrush(d.banner_color) };
    let _db = GdiObjectGuard(HGDIOBJ(dot_brush.0));
    let dot_pen = unsafe { CreatePen(PS_SOLID, 1, d.banner_color) };
    let _dp = GdiObjectGuard(HGDIOBJ(dot_pen.0));
    unsafe {
        let old_b = SelectObject(hdc, HGDIOBJ(dot_brush.0));
        let old_p = SelectObject(hdc, HGDIOBJ(dot_pen.0));
        let _ = Ellipse(
            hdc,
            scale(20, d.dpi),
            scale(50, d.dpi),
            scale(30, d.dpi),
            scale(60, d.dpi),
        );
        SelectObject(hdc, old_b);
        SelectObject(hdc, old_p);
    }

    // Draw title, badge text, and subtitle
    unsafe {
        SetBkMode(hdc, TRANSPARENT);
        let old_f = SelectObject(hdc, HGDIOBJ(d.font_title.0));
        SetTextColor(hdc, COLOR_HEADER_TEXT);
        let mut title_rc = RECT {
            left: scale(20, d.dpi),
            top: scale(12, d.dpi),
            right: scale(170, d.dpi),
            bottom: scale(42, d.dpi),
        };
        draw_text(hdc, &d.banner_title, &mut title_rc);

        SelectObject(hdc, HGDIOBJ(d.font_small.0));
        SetTextColor(hdc, COLOR_HEADER_SUB);
        let badge_label = if d.elevated {
            "Administrator"
        } else {
            "Standard User (Auto UAC)"
        };
        let mut b_text_rc = RECT {
            left: badge_rc.left + scale(8, d.dpi),
            top: badge_rc.top,
            right: badge_rc.right - scale(4, d.dpi),
            bottom: badge_rc.bottom,
        };
        draw_text(hdc, badge_label, &mut b_text_rc);

        SelectObject(hdc, HGDIOBJ(d.font_ui.0));
        SetTextColor(hdc, COLOR_HEADER_SUB);
        let mut sub_rc = RECT {
            left: scale(38, d.dpi),
            top: scale(44, d.dpi),
            right: scale(592, d.dpi),
            bottom: scale(68, d.dpi),
        };
        draw_text(hdc, &d.banner_subtitle, &mut sub_rc);

        SelectObject(hdc, old_f);
        let _ = EndPaint(hwnd, &ps);
    }
}

fn draw_text(hdc: HDC, text: &str, rc: &mut RECT) {
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: `wide` is mutable as required by `DrawTextW`, `rc` is valid stack memory.
    unsafe {
        let _ = DrawTextW(
            hdc,
            &mut wide,
            rc,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }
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

fn insert_tab(tab_ctrl: HWND, index: usize, label: &str) {
    let mut wide = str_to_utf16_nul(label, "tab_label").unwrap_or_else(|_| vec![0]);
    let item = TCITEMW {
        mask: TCIF_TEXT,
        pszText: windows::core::PWSTR(wide.as_mut_ptr()),
        ..TCITEMW::default()
    };
    // SAFETY: `item` and `wide` stay alive across the synchronous `SendMessageW`.
    unsafe {
        let _ = SendMessageW(
            tab_ctrl,
            TCM_INSERTITEMW,
            Some(WPARAM(index)),
            Some(LPARAM((&item as *const TCITEMW) as isize)),
        );
    }
}

fn configure_listview(lv: HWND, columns: &[(&str, i32)]) {
    // SAFETY: Enables smooth double-buffered full-row selection on `SysListView32`.
    unsafe {
        let _ = SendMessageW(
            lv,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            Some(WPARAM(0)),
            Some(LPARAM(
                (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER) as isize,
            )),
        );
    }
    for (idx, (title, width)) in columns.iter().enumerate() {
        let mut wide = str_to_utf16_nul(title, "col_title").unwrap_or_else(|_| vec![0]);
        let col = LVCOLUMNW {
            mask: LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM,
            cx: *width,
            pszText: windows::core::PWSTR(wide.as_mut_ptr()),
            iSubItem: idx as i32,
            ..LVCOLUMNW::default()
        };
        // SAFETY: `col` and `wide` live throughout `SendMessageW`.
        unsafe {
            let _ = SendMessageW(
                lv,
                LVM_INSERTCOLUMNW,
                Some(WPARAM(idx)),
                Some(LPARAM((&col as *const LVCOLUMNW) as isize)),
            );
        }
    }
}

fn clear_listview(lv: HWND) {
    // SAFETY: Clears all rows from `SysListView32`.
    unsafe {
        let _ = SendMessageW(lv, LVM_DELETEALLITEMS, Some(WPARAM(0)), Some(LPARAM(0)));
    }
}

fn insert_listview_row(lv: HWND, row: usize, values: &[&str]) {
    let Some(first) = values.first() else {
        return;
    };
    let mut wide0 = str_to_utf16_nul(first, "lv_item").unwrap_or_else(|_| vec![0]);
    let item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: row as i32,
        iSubItem: 0,
        pszText: windows::core::PWSTR(wide0.as_mut_ptr()),
        ..LVITEMW::default()
    };
    // SAFETY: `item` and `wide0` remain live across synchronous insertion.
    unsafe {
        let _ = SendMessageW(
            lv,
            LVM_INSERTITEMW,
            Some(WPARAM(0)),
            Some(LPARAM((&item as *const LVITEMW) as isize)),
        );
    }

    for (sub_idx, val) in values.iter().enumerate().skip(1) {
        let mut wide = str_to_utf16_nul(val, "lv_subitem").unwrap_or_else(|_| vec![0]);
        let sub_item = LVITEMW {
            iSubItem: sub_idx as i32,
            pszText: windows::core::PWSTR(wide.as_mut_ptr()),
            ..LVITEMW::default()
        };
        // SAFETY: `sub_item` and `wide` remain live across synchronous text update.
        unsafe {
            let _ = SendMessageW(
                lv,
                LVM_SETITEMTEXTW,
                Some(WPARAM(row)),
                Some(LPARAM((&sub_item as *const LVITEMW) as isize)),
            );
        }
    }
}

fn get_listview_sel(lv: HWND) -> Option<usize> {
    // SAFETY: Queries index of currently selected row (`-1` if none).
    let idx = unsafe {
        SendMessageW(
            lv,
            LVM_GETNEXTITEM,
            Some(WPARAM(usize::MAX)),
            Some(LPARAM(LVNI_SELECTED as isize)),
        )
    }
    .0;
    usize::try_from(idx).ok()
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

fn set_checkbox(chk: HWND, checked: bool) {
    let state = if checked {
        BST_CHECKED.0
    } else {
        BST_UNCHECKED.0
    };
    // SAFETY: Updates button check state.
    unsafe {
        let _ = SendMessageW(
            chk,
            BM_SETCHECK,
            Some(WPARAM(state as usize)),
            Some(LPARAM(0)),
        );
    }
}

fn get_checkbox(chk: HWND) -> bool {
    // SAFETY: Reads button check state.
    let res = unsafe { SendMessageW(chk, BM_GETCHECK, Some(WPARAM(0)), Some(LPARAM(0))) }.0;
    res == BST_CHECKED.0 as isize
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
    fn validate_profile_inputs_checks_keys_and_ips() {
        assert!(
            validate_profile_inputs(
                "adguard-family",
                "static",
                "94.140.14.15, 94.140.15.16",
                "2a10:50c0::bad1:ff"
            )
            .is_ok()
        );
        assert!(validate_profile_inputs("dhcp", "dhcp", "", "").is_ok());
        assert!(validate_profile_inputs("bad key", "static", "1.1.1.1", "").is_err());
        assert!(validate_profile_inputs("empty", "static", "", "").is_err());
        assert!(validate_profile_inputs("badip", "static", "999.0.0.1", "").is_err());
        assert!(validate_profile_inputs("zero", "static", "0.0.0.0", "").is_err());
        assert!(validate_profile_inputs("zerov6", "static", "", "::").is_err());
    }

    #[test]
    fn format_dns_mode_short_summarizes_families() {
        let both_dhcp = AdapterDnsConfig {
            ipv4: DnsFamilyConfig::Dhcp,
            ipv6: DnsFamilyConfig::Dhcp,
        };
        assert_eq!(format_dns_mode_short(&both_dhcp), "DHCP");

        let v4_static = AdapterDnsConfig {
            ipv4: DnsFamilyConfig::Static {
                servers: vec![Ipv4Addr::new(94, 140, 14, 14)],
            },
            ipv6: DnsFamilyConfig::Unavailable,
        };
        assert_eq!(format_dns_mode_short(&v4_static), "Static");
    }
}
