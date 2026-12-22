//! SetupAPI adapter disable/enable recovery, UAC elevation helpers, and shell launch wrappers.
//!
//! All raw `HDEVINFO`, `HKEY`, and `HANDLE` resources are wrapped in RAII `Drop` guards.

use std::env;
use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::RecvTimeoutError;
use std::thread;
use std::time::{Duration, Instant};

use windows::Win32::Devices::DeviceAndDriverInstallation::{
    DICS_DISABLE, DICS_ENABLE, DICS_FLAG_CONFIGSPECIFIC, DICS_FLAG_GLOBAL, DIF_PROPERTYCHANGE,
    DIGCF_PRESENT, DIREG_DRV, GUID_DEVCLASS_NET, HDEVINFO, SP_CLASSINSTALL_HEADER, SP_DEVINFO_DATA,
    SP_PROPCHANGE_PARAMS, SetupDiCallClassInstaller, SetupDiDestroyDeviceInfoList,
    SetupDiEnumDeviceInfo, SetupDiGetClassDevsW, SetupDiOpenDevRegKey,
    SetupDiSetClassInstallParamsW,
};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_CANCELLED, ERROR_NO_MORE_ITEMS, GetLastError, HANDLE, LPARAM, NO_ERROR,
    WPARAM,
};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
use windows::Win32::System::Registry::{
    HKEY, KEY_READ, REG_EXPAND_SZ, REG_SZ, RegCloseKey, RegQueryValueExW,
};
use windows::Win32::System::Threading::{CreateMutexW, GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW, SW_SHOWNORMAL, WM_APP};
use windows::core::PCWSTR;

use crate::adapters::{LinkChangeMonitor, enumerate_adapters, str_to_utf16_nul, u16_buf_to_string};
use crate::traits::{AdapterId, BackendError, normalize_guid};

/// Maximum network PnP device entries scanned in `GUID_DEVCLASS_NET`.
const MAX_NET_DEVICES: u32 = 1024;
/// Delay between disabling and re-enabling a network adapter during a bounce.
const ADAPTER_BOUNCE_PAUSE: Duration = Duration::from_millis(800);
/// Maximum retries when attempting to re-enable an adapter after disabling it.
const ENABLE_RETRY_ATTEMPTS: u32 = 3;
/// Short pause between re-enable retry attempts.
const ENABLE_RETRY_BACKOFF: Duration = Duration::from_millis(500);
/// Maximum bytes read from `NetCfgInstanceId` registry value.
const MAX_REG_VALUE_BYTES: usize = 256;
/// Named mutex enforcing single-instance GUI/tray execution per user session.
const SINGLE_INSTANCE_MUTEX: &str = r"Local\NetToggleRsSingleInstance";
/// Win32 `ERROR_ALREADY_EXISTS`.
const WIN32_ERROR_ALREADY_EXISTS: u32 = 183;
/// Win32 process creation flag hiding child console windows.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Hidden message window class name shared with `tray.rs` for single-instance wakeups.
pub const TRAY_MESSAGE_WINDOW_CLASS: &str = "NetToggleRsMessageWindow";
/// Custom message waking an existing tray/GUI instance to show the dashboard.
pub const WM_SHOW_DASHBOARD: u32 = WM_APP + 10;

/// RAII guard owning the per-session single-instance mutex handle.
pub struct SingleInstanceGuard {
    handle: HANDLE,
    /// `true` if another NetToggle RS GUI/tray instance is already running.
    pub already_running: bool,
}

impl SingleInstanceGuard {
    /// Acquires the single-instance mutex, reporting whether another instance holds it.
    pub fn acquire() -> Self {
        let Ok(name) = str_to_utf16_nul(SINGLE_INSTANCE_MUTEX, "mutex_name") else {
            return Self {
                handle: HANDLE::default(),
                already_running: false,
            };
        };
        // SAFETY: `name` is a valid NUL-terminated UTF-16 string.
        let handle = match unsafe { CreateMutexW(None, false, PCWSTR::from_raw(name.as_ptr())) } {
            Ok(h) => h,
            Err(_) => {
                return Self {
                    handle: HANDLE::default(),
                    already_running: false,
                };
            }
        };
        // SAFETY: Immediately checks whether `CreateMutexW` opened an existing mutex.
        let already_running = unsafe { GetLastError().0 } == WIN32_ERROR_ALREADY_EXISTS;
        Self {
            handle,
            already_running,
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.0.is_null() {
            // SAFETY: `self.handle` was returned by `CreateMutexW` and is closed once.
            let _ = unsafe { CloseHandle(self.handle) };
        }
    }
}

/// Signals an already-running NetToggle RS instance to show its dashboard window.
pub fn signal_existing_instance() -> bool {
    let Ok(class_name) = str_to_utf16_nul(TRAY_MESSAGE_WINDOW_CLASS, "window_class") else {
        return false;
    };
    // SAFETY: Searches for the existing hidden message-only window by class name.
    if let Ok(hwnd) = unsafe { FindWindowW(PCWSTR::from_raw(class_name.as_ptr()), None) }
        && !hwnd.0.is_null()
    {
        // SAFETY: `PostMessageW` is thread-safe across processes for custom `WM_APP` messages.
        let _ = unsafe { PostMessageW(Some(hwnd), WM_SHOW_DASHBOARD, WPARAM(0), LPARAM(0)) };
        return true;
    }
    false
}

/// Attaches stdout/stderr to the parent console when a GUI-subsystem binary runs CLI flags.
pub fn attach_parent_console() {
    // SAFETY: Safe Win32 call; fails harmlessly if there is no parent console.
    let _ = unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
}

/// Creates a `NetToggle RS.lnk` shortcut on the current user's Desktop pointing at this exe.
pub fn create_desktop_shortcut() -> Result<PathBuf, BackendError> {
    let exe_path = env::current_exe().map_err(|err| BackendError::Win32 {
        operation: "current_exe",
        target: "nettoggle-rs".to_owned(),
        code: u32::try_from(err.raw_os_error().unwrap_or(0)).unwrap_or(0),
        message: err.to_string(),
    })?;
    let user_profile = env::var_os("USERPROFILE").ok_or_else(|| BackendError::InvalidInput {
        field: "USERPROFILE",
        detail: "USERPROFILE environment variable is not set".to_owned(),
    })?;
    let desktop = PathBuf::from(user_profile).join("Desktop");
    let link_path = desktop.join("NetToggle RS.lnk");
    let work_dir = exe_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| desktop.clone());

    let script = "$ws = New-Object -ComObject WScript.Shell; \
        $sc = $ws.CreateShortcut($env:NT_LINK); \
        $sc.TargetPath = $env:NT_TARGET; \
        $sc.WorkingDirectory = $env:NT_WORKDIR; \
        $sc.IconLocation = $env:NT_TARGET + ',0'; \
        $sc.Description = 'NetToggle RS — Network Adapter, DNS & ICS Manager'; \
        $sc.Save()";

    let status = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("NT_LINK", &link_path)
        .env("NT_TARGET", &exe_path)
        .env("NT_WORKDIR", &work_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|err| BackendError::Win32 {
            operation: "create_desktop_shortcut",
            target: link_path.to_string_lossy().into_owned(),
            code: u32::try_from(err.raw_os_error().unwrap_or(0)).unwrap_or(0),
            message: err.to_string(),
        })?;
    if !status.success() {
        return Err(BackendError::Win32 {
            operation: "create_desktop_shortcut",
            target: link_path.to_string_lossy().into_owned(),
            code: status.code().unwrap_or(1) as u32,
            message: "PowerShell failed to create Desktop shortcut".to_owned(),
        });
    }
    Ok(link_path)
}

/// RAII guard for SetupAPI device information sets (`HDEVINFO`).
struct DevInfoSetGuard(HDEVINFO);

impl Drop for DevInfoSetGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` was returned by `SetupDiGetClassDevsW` and is destroyed once.
            if let Err(err) = unsafe { SetupDiDestroyDeviceInfoList(self.0) } {
                tracing::warn!(error = %err, "SetupDiDestroyDeviceInfoList failed");
            }
        }
    }
}

/// RAII guard for Windows registry keys (`HKEY`).
struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: `self.0` was opened by `SetupDiOpenDevRegKey` and is closed once.
            let status = unsafe { RegCloseKey(self.0) };
            if status != NO_ERROR {
                tracing::warn!(code = status.0, "RegCloseKey failed");
            }
        }
    }
}

/// RAII guard for process token handles (`HANDLE`).
struct TokenGuard(HANDLE);

impl Drop for TokenGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: `self.0` was opened by `OpenProcessToken` and is closed once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// Returns `true` when the current process runs with an elevated administrator token.
pub fn is_process_elevated() -> bool {
    let mut raw_token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `raw_token` is a valid out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) }.is_err() {
        return false;
    }
    let token = TokenGuard(raw_token);

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut return_len = 0u32;
    let buf_len = match u32::try_from(size_of::<TOKEN_ELEVATION>()) {
        Ok(len) => len,
        Err(_) => return false,
    };
    // SAFETY: `elevation` is writable for `buf_len` bytes and matches `TokenElevation`.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>()),
            buf_len,
            &mut return_len,
        )
    };
    ok.is_ok() && elevation.TokenIsElevated != 0
}

/// Quotes a single CLI argument using standard Windows `CommandLineToArgvW` rules.
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"'))
    {
        return arg.to_owned();
    }

    let mut out = String::with_capacity(arg.len().saturating_add(2));
    out.push('"');
    let mut pending_backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => pending_backslashes = pending_backslashes.saturating_add(1),
            '"' => {
                out.extend(std::iter::repeat_n(
                    '\\',
                    pending_backslashes.saturating_mul(2).saturating_add(1),
                ));
                out.push('"');
                pending_backslashes = 0;
            }
            other => {
                out.extend(std::iter::repeat_n('\\', pending_backslashes));
                out.push(other);
                pending_backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n(
        '\\',
        pending_backslashes.saturating_mul(2),
    ));
    out.push('"');
    out
}

/// Relaunches the current executable with UAC elevation (`ShellExecuteW` `"runas"`).
pub fn relaunch_elevated(args: &[String]) -> Result<(), BackendError> {
    let exe_path = env::current_exe().map_err(|err| BackendError::Win32 {
        operation: "current_exe",
        target: "nettoggle-rs".to_owned(),
        code: u32::try_from(err.raw_os_error().unwrap_or(0)).unwrap_or(0),
        message: err.to_string(),
    })?;
    let exe_str = exe_path.to_string_lossy();
    let param_str = args
        .iter()
        .map(|arg| quote_windows_arg(arg))
        .collect::<Vec<_>>()
        .join(" ");

    let verb = str_to_utf16_nul("runas", "verb")?;
    let file = str_to_utf16_nul(&exe_str, "exe_path")?;
    let params = str_to_utf16_nul(&param_str, "parameters")?;

    tracing::info!(
        exe = %exe_str,
        args = %param_str,
        "requesting UAC elevation for mutating action"
    );

    // SAFETY: All UTF-16 buffers are NUL-terminated and live throughout `ShellExecuteW`.
    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR::from_raw(verb.as_ptr()),
            PCWSTR::from_raw(file.as_ptr()),
            PCWSTR::from_raw(params.as_ptr()),
            None,
            SW_SHOWNORMAL,
        )
    };
    let code = result.0 as isize;
    if code <= 32 {
        let detail = if code == 5 {
            "elevation request was denied".to_owned()
        } else {
            format!("ShellExecuteW(runas) returned {code}")
        };
        if code == i64::from(ERROR_CANCELLED.0) as isize {
            return Err(BackendError::Win32 {
                operation: "ShellExecuteW(runas)",
                target: exe_str.into_owned(),
                code: ERROR_CANCELLED.0,
                message: "UAC prompt was cancelled by the user".to_owned(),
            });
        }
        return Err(BackendError::Win32 {
            operation: "ShellExecuteW(runas)",
            target: exe_str.into_owned(),
            code: u32::try_from(code).unwrap_or(0),
            message: detail,
        });
    }
    Ok(())
}

/// Opens a file or folder with the default Windows shell handler (`ShellExecuteW` `"open"`).
pub fn open_path_with_shell(path: &Path) -> Result<(), BackendError> {
    let target = path.to_string_lossy();
    let verb = str_to_utf16_nul("open", "verb")?;
    let file = str_to_utf16_nul(&target, "path")?;

    // SAFETY: UTF-16 buffers are NUL-terminated and live for the duration of the call.
    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR::from_raw(verb.as_ptr()),
            PCWSTR::from_raw(file.as_ptr()),
            None,
            None,
            SW_SHOWNORMAL,
        )
    };
    let code = result.0 as isize;
    if code <= 32 {
        return Err(BackendError::Win32 {
            operation: "ShellExecuteW(open)",
            target: target.into_owned(),
            code: u32::try_from(code).unwrap_or(0),
            message: format!("failed to open path (ShellExecuteW returned {code})"),
        });
    }
    Ok(())
}

/// Disables and re-enables a single adapter matched strictly by GUID via SetupAPI.
///
/// When `revert_timeout_secs` is `Some(secs)` and the adapter carried the active default
/// route, monitors link recovery event-driven via [`LinkChangeMonitor`] and issues a
/// recovery re-enable if the interface does not return `Up` before the timeout expires.
pub fn bounce_adapter_with_recovery(
    adapter: &AdapterId,
    revert_timeout_secs: Option<u64>,
) -> Result<(), BackendError> {
    let target_guid = normalize_guid(&adapter.guid)?;
    let initial_adapters = enumerate_adapters()?;
    let target_info = initial_adapters
        .iter()
        .find(|info| info.id.guid == target_guid)
        .ok_or_else(|| BackendError::AdapterNotFound {
            selector: target_guid.clone(),
        })?;
    let was_default_route = target_info.has_default_route;

    // Start link watcher before bouncing when recovery verification is requested.
    let monitor_pair = if was_default_route && revert_timeout_secs.is_some() {
        match LinkChangeMonitor::start(64, false) {
            Ok(pair) => Some(pair),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "could not start recovery LinkChangeMonitor; continuing with enable retries"
                );
                None
            }
        }
    } else {
        None
    };

    tracing::info!(
        adapter = %target_info.friendly_name,
        luid = format_args!("{:#018x}", adapter.luid),
        guid = %target_guid,
        carries_default_route = was_default_route,
        "disabling network adapter via SetupAPI"
    );
    set_adapter_enabled_by_guid(&target_guid, false)?;

    thread::sleep(ADAPTER_BOUNCE_PAUSE);

    let mut last_enable_err = None;
    for attempt in 1..=ENABLE_RETRY_ATTEMPTS {
        match set_adapter_enabled_by_guid(&target_guid, true) {
            Ok(()) => {
                last_enable_err = None;
                tracing::info!(
                    adapter = %target_info.friendly_name,
                    guid = %target_guid,
                    attempt,
                    "re-enabled network adapter via SetupAPI"
                );
                break;
            }
            Err(err) => {
                tracing::warn!(
                    adapter = %target_info.friendly_name,
                    guid = %target_guid,
                    attempt,
                    error = %err,
                    "SetupAPI re-enable attempt failed; retrying"
                );
                last_enable_err = Some(err);
                thread::sleep(ENABLE_RETRY_BACKOFF);
            }
        }
    }
    if let Some(err) = last_enable_err {
        return Err(err);
    }

    if let (Some(secs), Some((_monitor, rx))) = (revert_timeout_secs, monitor_pair)
        && secs > 0
        && was_default_route
    {
        let deadline = Instant::now() + Duration::from_secs(secs);
        let mut recovered = is_adapter_up_with_ip(&target_guid);
        while !recovered {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match rx.recv_timeout(remaining) {
                Ok(_) => {
                    recovered = is_adapter_up_with_ip(&target_guid);
                }
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
            }
        }

        if recovered {
            tracing::info!(
                adapter = %target_info.friendly_name,
                guid = %target_guid,
                "active uplink connectivity confirmed restored; auto-revert cancelled"
            );
        } else {
            tracing::warn!(
                adapter = %target_info.friendly_name,
                guid = %target_guid,
                timeout_secs = secs,
                "uplink did not recover within timeout; triggering safety re-enable"
            );
            if let Err(err) = set_adapter_enabled_by_guid(&target_guid, true) {
                tracing::error!(
                    guid = %target_guid,
                    error = %err,
                    "safety re-enable failed after recovery timeout"
                );
            }
        }
    }

    Ok(())
}

fn is_adapter_up_with_ip(guid: &str) -> bool {
    enumerate_adapters()
        .map(|list| {
            list.iter().any(|info| {
                info.id.guid == guid
                    && info.status.is_up()
                    && (!info.ipv4_addresses.is_empty() || !info.ipv6_addresses.is_empty())
            })
        })
        .unwrap_or(false)
}

/// Enables or disables the PnP network adapter matching `target_guid` (`NetCfgInstanceId`).
pub fn set_adapter_enabled_by_guid(target_guid: &str, enable: bool) -> Result<(), BackendError> {
    let normalized = normalize_guid(target_guid)?;
    // SAFETY: Queries present network class devices with standard Win32 flags.
    let dev_info =
        unsafe { SetupDiGetClassDevsW(Some(&GUID_DEVCLASS_NET), None, None, DIGCF_PRESENT) }
            .map_err(|err| {
                BackendError::from_hresult(
                    "SetupDiGetClassDevsW",
                    &normalized,
                    err.code().0,
                    err.message(),
                )
            })?;
    let guard = DevInfoSetGuard(dev_info);

    let net_cfg_name = str_to_utf16_nul("NetCfgInstanceId", "NetCfgInstanceId")?;

    for index in 0..MAX_NET_DEVICES {
        let mut dev_data = SP_DEVINFO_DATA {
            cbSize: u32::try_from(size_of::<SP_DEVINFO_DATA>()).unwrap_or(0),
            ..SP_DEVINFO_DATA::default()
        };

        // SAFETY: `guard.0` is live and `dev_data.cbSize` is initialized properly.
        if let Err(err) = unsafe { SetupDiEnumDeviceInfo(guard.0, index, &mut dev_data) } {
            let code = err.code().0 as u32 & 0xFFFF;
            if code == ERROR_NO_MORE_ITEMS.0 {
                break;
            }
            return Err(BackendError::from_hresult(
                "SetupDiEnumDeviceInfo",
                &normalized,
                err.code().0,
                err.message(),
            ));
        }

        let Some(dev_guid) = read_net_cfg_instance_id(guard.0, &dev_data, &net_cfg_name) else {
            continue;
        };
        if dev_guid != normalized {
            continue;
        }

        let state_change = if enable { DICS_ENABLE } else { DICS_DISABLE };
        let params = SP_PROPCHANGE_PARAMS {
            ClassInstallHeader: SP_CLASSINSTALL_HEADER {
                cbSize: u32::try_from(size_of::<SP_CLASSINSTALL_HEADER>()).unwrap_or(0),
                InstallFunction: DIF_PROPERTYCHANGE,
            },
            StateChange: state_change,
            Scope: DICS_FLAG_CONFIGSPECIFIC,
            HwProfile: 0,
        };
        let params_size = u32::try_from(size_of::<SP_PROPCHANGE_PARAMS>()).unwrap_or(0);

        // SAFETY: `params` begins with `SP_CLASSINSTALL_HEADER` and stays alive across the call.
        unsafe {
            SetupDiSetClassInstallParamsW(
                guard.0,
                Some(&dev_data),
                Some(&params.ClassInstallHeader),
                params_size,
            )
        }
        .map_err(|err| {
            BackendError::from_hresult(
                "SetupDiSetClassInstallParamsW",
                &normalized,
                err.code().0,
                err.message(),
            )
        })?;

        // SAFETY: Class install parameters were just installed for `dev_data`.
        unsafe { SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, guard.0, Some(&dev_data)) }
            .map_err(|err| {
                BackendError::from_hresult(
                    "SetupDiCallClassInstaller(DIF_PROPERTYCHANGE)",
                    &normalized,
                    err.code().0,
                    err.message(),
                )
            })?;

        return Ok(());
    }

    Err(BackendError::AdapterNotFound {
        selector: normalized,
    })
}

fn read_net_cfg_instance_id(
    dev_info: HDEVINFO,
    dev_data: &SP_DEVINFO_DATA,
    value_name_utf16: &[u16],
) -> Option<String> {
    // SAFETY: Opens the read-only driver registry key for an enumerated device.
    let key = unsafe {
        SetupDiOpenDevRegKey(
            dev_info,
            dev_data,
            DICS_FLAG_GLOBAL.0,
            0,
            DIREG_DRV,
            KEY_READ.0,
        )
    }
    .ok()?;
    let key_guard = RegKeyGuard(key);

    let mut reg_type = Default::default();
    let mut raw_bytes = [0u8; MAX_REG_VALUE_BYTES];
    let mut byte_len = u32::try_from(raw_bytes.len()).ok()?;

    // SAFETY: `raw_bytes` is writable for `byte_len` bytes and `value_name_utf16` is NUL-terminated.
    let status = unsafe {
        RegQueryValueExW(
            key_guard.0,
            PCWSTR::from_raw(value_name_utf16.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(raw_bytes.as_mut_ptr()),
            Some(&mut byte_len),
        )
    };
    if status != NO_ERROR || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        return None;
    }

    let used = (byte_len as usize).min(raw_bytes.len());
    let slice = raw_bytes.get(..used)?;
    let mut units = Vec::with_capacity(used / 2);
    for chunk in slice.chunks_exact(2) {
        if let [lo, hi] = *chunk {
            units.push(u16::from_le_bytes([lo, hi]));
        }
    }
    let text = u16_buf_to_string(&units, "NetCfgInstanceId").ok()?;
    normalize_guid(&text).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn quote_windows_arg_handles_spaces_quotes_and_backslashes() {
        assert_eq!(quote_windows_arg("simple"), "simple");
        assert_eq!(quote_windows_arg("two words"), "\"two words\"");
        assert_eq!(
            quote_windows_arg(r#"C:\Program Files\App\"#),
            r#""C:\Program Files\App\\""#
        );
        assert_eq!(quote_windows_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_windows_arg(""), "\"\"");
    }
}
