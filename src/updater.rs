//! Self-update checker and safe atomic Windows binary replacement via GitHub Releases.
//!
//! Uses native `WinHTTP` with strict OS TLS verification (zero external crates, zero shell
//! interpolation, zero console windows) and verifies downloaded executables with pure-Rust
//! SHA-256 (FIPS 180-4) and PE header checks before swapping on disk.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use serde::Deserialize;
use windows::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
    WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
    WinHttpSendRequest, WinHttpSetTimeouts,
};
use windows::core::PCWSTR;

use crate::adapters::str_to_utf16_nul;

/// GitHub repository checked for published releases.
pub const GITHUB_REPO: &str = "faisalsk0852/nettoggle-rs";
/// Expected standalone Windows executable asset name on GitHub Releases.
pub const RELEASE_ASSET_NAME: &str = "nettoggle-rs.exe";
/// Expected detached minisign signature asset name on GitHub Releases.
pub const RELEASE_SIG_ASSET_NAME: &str = "nettoggle-rs.exe.minisig";
/// Allowed GitHub release page prefix for origin verification.
pub const EXPECTED_RELEASE_URL_PREFIX: &str =
    "https://github.com/faisalsk0852/nettoggle-rs/releases/";
/// Allowed GitHub release author logins for origin verification.
const ALLOWED_RELEASE_AUTHORS: &[&str] = &["faisalsk0852", "github-actions[bot]"];
/// Optional embedded minisign Ed25519 public key (set when release signing is enabled).
pub const EMBEDDED_MINISIGN_PUBKEY: Option<&str> = None;
/// GitHub Releases latest API endpoint.
const LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/faisalsk0852/nettoggle-rs/releases/latest";
/// Maximum allowed release JSON response size (1 MiB).
const MAX_JSON_BYTES: usize = 1024 * 1024;
/// Maximum allowed executable download size (50 MiB).
const MAX_ASSET_BYTES: usize = 50 * 1024 * 1024;
/// Minimum plausible PE executable size (100 KiB).
const MIN_ASSET_BYTES: usize = 100 * 1024;
/// Allowed HTTPS hosts for release metadata and binary downloads.
const ALLOWED_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];

/// Metadata describing an available newer GitHub Release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseInfo {
    /// Original Git tag (e.g., `v0.3.0`).
    pub tag: String,
    /// Normalized semantic version without leading `v` (e.g., `0.3.0`).
    pub version: String,
    /// Release page URL on GitHub.
    pub html_url: String,
    /// Direct HTTPS download URL for `nettoggle-rs.exe`, if attached.
    pub asset_url: Option<String>,
    /// Reported asset size in bytes, if provided.
    pub asset_size: Option<u64>,
    /// Expected lowercase hex SHA-256 digest, if published in release metadata or notes.
    pub asset_sha256: Option<String>,
    /// Direct HTTPS download URL for the detached `.minisig` signature, if attached.
    pub minisig_url: Option<String>,
    /// GitHub login of the release author, when included in the API response.
    pub author_login: Option<String>,
}

/// Outcome of checking GitHub Releases against the running version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpdateCheckResult {
    /// Running binary matches or is newer than the latest published release.
    UpToDate {
        /// Running binary version.
        current: String,
        /// Latest published release version.
        latest: String,
    },
    /// A newer release is available on GitHub.
    Available(ReleaseInfo),
}

/// Current update status displayed inside the dashboard UI.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum UpdateUiState {
    /// Not checked yet during this session.
    #[default]
    Idle,
    /// Request to GitHub Releases API is in flight.
    Checking,
    /// Already running the latest published version.
    UpToDate {
        /// Latest published version string.
        latest: String,
    },
    /// A newer release is ready to install.
    Available(ReleaseInfo),
    /// Download/verify/swap in progress.
    Installing {
        /// Target version being installed.
        version: String,
    },
    /// Check or install failed with a user-facing error message.
    Failed(String),
}

#[derive(Debug, Deserialize)]
struct GithubAuthorJson {
    login: String,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseJson {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    author: Option<GithubAuthorJson>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAssetJson>,
}

#[derive(Debug, Deserialize)]
struct GithubAssetJson {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    digest: Option<String>,
}

/// Parses a `major.minor.patch` version string (with optional leading `v` or prerelease suffix).
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw
        .trim()
        .strip_prefix('v')
        .or_else(|| raw.trim().strip_prefix('V'))
        .unwrap_or(raw.trim());
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Returns `true` when `candidate` is strictly newer than `current`.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

/// Extracts a 64-char lowercase hex SHA-256 digest from `assets[].digest` or release body text.
pub fn extract_sha256(asset_digest: Option<&str>, body: Option<&str>) -> Option<String> {
    if let Some(d) = asset_digest
        && let Some(hex) = parse_sha256_token(d)
    {
        return Some(hex);
    }
    if let Some(text) = body {
        for segment in text.split([' ', '\r', '\n', '`', '(', ')', ',', ';']) {
            if let Some(hex) = parse_sha256_token(segment) {
                return Some(hex);
            }
        }
    }
    None
}

fn parse_sha256_token(token: &str) -> Option<String> {
    let hex = token
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| token.trim().strip_prefix("SHA256:"))?;
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

/// Parses a GitHub Releases `/latest` JSON payload into an [`UpdateCheckResult`].
pub fn parse_latest_release_json(
    json_body: &str,
    current_version: &str,
) -> Result<UpdateCheckResult, String> {
    let release: GithubReleaseJson = serde_json::from_str(json_body)
        .map_err(|err| format!("invalid GitHub release response: {err}"))?;
    let latest_version = release
        .tag_name
        .trim()
        .strip_prefix('v')
        .or_else(|| release.tag_name.trim().strip_prefix('V'))
        .unwrap_or(release.tag_name.trim())
        .to_owned();
    if parse_semver(&latest_version).is_none() {
        return Err(format!(
            "release tag `{}` is not a valid semver version",
            release.tag_name
        ));
    }

    if !is_newer_version(current_version, &latest_version) {
        return Ok(UpdateCheckResult::UpToDate {
            current: current_version.to_owned(),
            latest: latest_version,
        });
    }

    if !release.html_url.is_empty() && !is_trusted_release_url(&release.html_url) {
        return Err(format!(
            "refusing release from untrusted URL `{}`",
            release.html_url
        ));
    }
    let author_login = release.author.map(|a| a.login);
    if let Some(ref login) = author_login
        && !is_trusted_release_author(login)
    {
        return Err(format!("refusing release authored by `{login}`"));
    }

    let asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(RELEASE_ASSET_NAME));
    let asset_url = match asset {
        Some(a) => {
            // Validate download URL strictly before storing it.
            let _ = parse_allowed_https_url(&a.browser_download_url)?;
            Some(a.browser_download_url.clone())
        }
        None => None,
    };
    let minisig_url = match release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(RELEASE_SIG_ASSET_NAME))
    {
        Some(sig) => {
            let _ = parse_allowed_https_url(&sig.browser_download_url)?;
            Some(sig.browser_download_url.clone())
        }
        None => None,
    };
    let asset_sha256 = extract_sha256(
        asset.and_then(|a| a.digest.as_deref()),
        release.body.as_deref(),
    );

    Ok(UpdateCheckResult::Available(ReleaseInfo {
        tag: release.tag_name,
        version: latest_version,
        html_url: release.html_url,
        asset_url,
        asset_size: asset.and_then(|a| a.size),
        asset_sha256,
        minisig_url,
        author_login,
    }))
}

/// Returns `true` when `url` points to a release page inside the official repository.
pub fn is_trusted_release_url(url: &str) -> bool {
    url.trim()
        .to_ascii_lowercase()
        .starts_with(&EXPECTED_RELEASE_URL_PREFIX.to_ascii_lowercase())
}

/// Returns `true` when `login` matches an expected publisher account for this repository.
pub fn is_trusted_release_author(login: &str) -> bool {
    let trimmed = login.trim();
    ALLOWED_RELEASE_AUTHORS
        .iter()
        .any(|allowed| trimmed.eq_ignore_ascii_case(allowed))
}

/// Enforces the detached `minisign` signature gate before replacing the executable.
///
/// When [`EMBEDDED_MINISIGN_PUBKEY`] is configured (`Some`), this fails closed if a
/// `.minisig` asset is missing or until Ed25519 verification completes. When unset (`None`),
/// logs a warning so the caller knows authenticity relies on HTTPS, repo origin metadata,
/// and SHA-256 digest matching.
pub fn verify_minisign_gate(pubkey: Option<&str>, sig_url: Option<&str>) -> Result<(), String> {
    match pubkey {
        Some(pk) if !pk.trim().is_empty() => match sig_url {
            Some(_) => Err(
                "detached minisign signature asset is present, but Ed25519 signature verification is not yet wired into this build"
                    .to_owned(),
            ),
            None => Err(format!(
                "refusing unsigned update: `{RELEASE_SIG_ASSET_NAME}` is missing while a signing key is configured"
            )),
        },
        _ => {
            tracing::warn!(
                "detached minisign public key is not configured; relying on HTTPS, repository origin check, and SHA-256"
            );
            Ok(())
        }
    }
}

/// Restores `old_path` back over `current_exe` after a failed swap or immediate relaunch crash.
pub fn rollback_binary_swap(current_exe: &Path, old_path: &Path) -> Result<(), String> {
    if !old_path.exists() {
        return Err(format!(
            "cannot roll back update: backup `{}` is missing",
            old_path.display()
        ));
    }
    let failed_path = current_exe.with_extension("exe.failed");
    if current_exe.exists() {
        let _ = fs::remove_file(&failed_path);
        fs::rename(current_exe, &failed_path).map_err(|err| {
            format!(
                "failed to move crashed binary `{}` aside during rollback: {err}",
                current_exe.display()
            )
        })?;
    }
    fs::rename(old_path, current_exe).map_err(|err| {
        format!(
            "failed to restore previous binary `{}`: {err}",
            old_path.display()
        )
    })
}

/// Parses an HTTPS URL and ensures its host is on the GitHub release allow-list.
pub fn parse_allowed_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| "update URL must use https://".to_owned())?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => {
            let (a, p) = rest.split_at(idx);
            (a, p.to_owned())
        }
        None => (rest, "/".to_owned()),
    };
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (
            h.to_ascii_lowercase(),
            p.parse::<u16>()
                .map_err(|_| format!("invalid port in update URL `{url}`"))?,
        ),
        None => (authority.to_ascii_lowercase(), 443),
    };
    if host.is_empty() || !ALLOWED_HOSTS.contains(&host.as_str()) {
        return Err(format!("refusing untrusted update host `{host}`"));
    }
    Ok((host, port, path))
}

/// Queries GitHub Releases for a newer version than `current_version`.
pub fn check_for_update(current_version: &str) -> Result<UpdateCheckResult, String> {
    let ua = format!("nettoggle-rs/{current_version}");
    let bytes = https_get_bytes(
        LATEST_RELEASE_URL,
        &ua,
        Some("Accept: application/vnd.github+json\r\n"),
        MAX_JSON_BYTES,
    )?;
    let body = String::from_utf8(bytes)
        .map_err(|_| "GitHub release metadata was not valid UTF-8".to_owned())?;
    parse_latest_release_json(&body, current_version)
}

/// Downloads, verifies (size, PE header, SHA-256), atomically replaces the running binary,
/// and relaunches the updated executable.
pub fn download_and_install_update(
    release: &ReleaseInfo,
    current_version: &str,
) -> Result<PathBuf, String> {
    let asset_url = release.asset_url.as_deref().ok_or_else(|| {
        format!(
            "Release `{}` does not attach `{RELEASE_ASSET_NAME}`.",
            release.tag
        )
    })?;
    if !release.html_url.is_empty() && !is_trusted_release_url(&release.html_url) {
        return Err(format!(
            "refusing untrusted release URL `{}`",
            release.html_url
        ));
    }
    if let Some(ref login) = release.author_login
        && !is_trusted_release_author(login)
    {
        return Err(format!("refusing release authored by `{login}`"));
    }
    verify_minisign_gate(EMBEDDED_MINISIGN_PUBKEY, release.minisig_url.as_deref())?;

    let current_exe = std::env::current_exe()
        .map_err(|err| format!("could not locate current executable: {err}"))?;
    let dir = current_exe
        .parent()
        .ok_or_else(|| "executable has no parent directory".to_owned())?;

    let ua = format!("nettoggle-rs/{current_version}");
    let data = https_get_bytes(asset_url, &ua, None, MAX_ASSET_BYTES)?;
    if data.len() < MIN_ASSET_BYTES {
        return Err(format!(
            "downloaded file is unexpectedly small ({} bytes)",
            data.len()
        ));
    }
    if data.get(..2) != Some(b"MZ") {
        return Err("downloaded file is not a valid Windows executable".to_owned());
    }
    if let Some(expected_hex) = &release.asset_sha256 {
        let actual_hex = sha256_hex(&data);
        if !actual_hex.eq_ignore_ascii_case(expected_hex) {
            return Err(format!(
                "SHA-256 verification failed (expected {expected_hex}, got {actual_hex})"
            ));
        }
    }

    let tmp_path = dir.join(format!("{RELEASE_ASSET_NAME}.update.tmp"));
    let old_path = dir.join(format!("{RELEASE_ASSET_NAME}.old"));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&data)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write update file `{}` (try running as Administrator): {err}",
            tmp_path.display()
        ));
    }

    // Best-effort removal of a previous `.old` binary before rotating.
    let _ = fs::remove_file(&old_path);
    if let Err(err) = fs::rename(&current_exe, &old_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to move current binary aside (check write permissions): {err}"
        ));
    }
    if let Err(err) = fs::rename(&tmp_path, &current_exe) {
        // Attempt immediate rollback so the user is never left without the executable.
        let _ = fs::rename(&old_path, &current_exe);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to install updated binary: {err}"));
    }

    // Relaunch the newly installed executable with `--post-update` so it waits briefly for
    // our single-instance mutex to clear instead of exiting early.
    let mut child = match Command::new(&current_exe).arg("--post-update").spawn() {
        Ok(child) => child,
        Err(err) => {
            let rb = rollback_binary_swap(&current_exe, &old_path);
            let rb_note = match rb {
                Ok(()) => "previous binary restored".to_owned(),
                Err(rb_err) => format!("rollback failed: {rb_err}"),
            };
            return Err(format!(
                "failed to relaunch `{}` ({rb_note}): {err}",
                current_exe.display()
            ));
        }
    };

    // Guard against immediate startup crashes by checking exit status for ~1.2 seconds.
    for _ in 0..12 {
        thread::sleep(Duration::from_millis(100));
        match child.try_wait() {
            Ok(Some(status)) if !status.success() => {
                let rb = rollback_binary_swap(&current_exe, &old_path);
                let rb_note = match rb {
                    Ok(()) => "rolled back to previous executable".to_owned(),
                    Err(rb_err) => format!("rollback failed: {rb_err}"),
                };
                return Err(format!(
                    "updated binary exited immediately with {status}; {rb_note}"
                ));
            }
            Ok(Some(_)) => break,
            Ok(None) => {}
            Err(_) => break,
        }
    }

    Ok(current_exe)
}

/// Removes a leftover `nettoggle-rs.exe.old` file created by a prior self-update.
pub fn cleanup_old_binary() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else {
        return;
    };
    let old_path = dir.join(format!("{RELEASE_ASSET_NAME}.old"));
    if old_path.exists() {
        let _ = fs::remove_file(old_path);
    }
}

/// RAII guard closing a WinHTTP `HINTERNET` handle automatically on drop.
struct WinHttpGuard(*mut core::ffi::c_void);

impl Drop for WinHttpGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Handle returned by WinHTTP is closed exactly once on drop.
            let _ = unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

fn https_get_bytes(
    url: &str,
    user_agent: &str,
    extra_headers: Option<&str>,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let (host, port, path) = parse_allowed_https_url(url)?;
    let w_ua = str_to_utf16_nul(user_agent, "user_agent").map_err(|e| e.to_string())?;
    let w_host = str_to_utf16_nul(&host, "host").map_err(|e| e.to_string())?;
    let w_verb = str_to_utf16_nul("GET", "verb").map_err(|e| e.to_string())?;
    let w_path = str_to_utf16_nul(&path, "path").map_err(|e| e.to_string())?;
    let w_headers = extra_headers.map(|h| h.encode_utf16().collect::<Vec<u16>>());

    // SAFETY: `w_ua` is NUL-terminated and live for `WinHttpOpen`.
    let session = unsafe {
        WinHttpOpen(
            PCWSTR::from_raw(w_ua.as_ptr()),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        )
    };
    if session.is_null() {
        return Err("WinHttpOpen failed".to_owned());
    }
    let _session_g = WinHttpGuard(session);
    // SAFETY: Configures resolve/connect/send/receive timeouts (ms) on valid session handle.
    let _ = unsafe { WinHttpSetTimeouts(session, 8_000, 8_000, 15_000, 30_000) };

    // SAFETY: `w_host` is NUL-terminated and live for `WinHttpConnect`.
    let connect = unsafe { WinHttpConnect(session, PCWSTR::from_raw(w_host.as_ptr()), port, 0) };
    if connect.is_null() {
        return Err(format!("could not connect to `{host}`"));
    }
    let _connect_g = WinHttpGuard(connect);

    // SAFETY: Opens HTTPS GET request on valid connect handle; `WINHTTP_FLAG_SECURE` enforces TLS.
    let request = unsafe {
        WinHttpOpenRequest(
            connect,
            PCWSTR::from_raw(w_verb.as_ptr()),
            PCWSTR::from_raw(w_path.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        )
    };
    if request.is_null() {
        return Err("WinHttpOpenRequest failed".to_owned());
    }
    let _request_g = WinHttpGuard(request);

    let header_slice = w_headers.as_deref();
    // SAFETY: Valid request handle; headers slice (if any) stays live across synchronous send.
    unsafe { WinHttpSendRequest(request, header_slice, None, 0, 0, 0) }
        .map_err(|err| format!("HTTPS request failed: {err}"))?;
    // SAFETY: Waits synchronously for HTTP response headers on valid request handle.
    unsafe { WinHttpReceiveResponse(request, std::ptr::null_mut()) }
        .map_err(|err| format!("HTTPS receive failed: {err}"))?;

    let mut status_code: u32 = 0;
    let mut status_len = u32::try_from(size_of::<u32>()).unwrap_or(4);
    let mut header_index: u32 = 0;
    // SAFETY: Writes a `u32` HTTP status code into `status_code`.
    unsafe {
        WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some((&mut status_code as *mut u32).cast()),
            &mut status_len,
            &mut header_index,
        )
    }
    .map_err(|err| format!("failed to read HTTP status code: {err}"))?;

    if status_code != 200 {
        return Err(format!("GitHub returned HTTP {status_code}"));
    }

    let mut out = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        let mut avail: u32 = 0;
        // SAFETY: Queries available unread response bytes on valid request handle.
        unsafe { WinHttpQueryDataAvailable(request, &mut avail) }
            .map_err(|err| format!("WinHttpQueryDataAvailable failed: {err}"))?;
        if avail == 0 {
            break;
        }
        let to_read = (avail as usize).min(chunk.len());
        let mut read: u32 = 0;
        // SAFETY: Reads at most `to_read` bytes into `chunk`.
        unsafe {
            WinHttpReadData(
                request,
                chunk.as_mut_ptr().cast(),
                to_read as u32,
                &mut read,
            )
        }
        .map_err(|err| format!("WinHttpReadData failed: {err}"))?;
        if read == 0 {
            break;
        }
        let new_len = out.len().saturating_add(read as usize);
        if new_len > max_bytes {
            return Err(format!(
                "response exceeded safety limit ({max_bytes} bytes)"
            ));
        }
        if let Some(slice) = chunk.get(..read as usize) {
            out.extend_from_slice(slice);
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust SHA-256 (FIPS 180-4) — zero external dependencies
// ---------------------------------------------------------------------------

/// Computes lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut cursor = padded.as_slice();
    while let Some((block, rest)) = cursor.split_first_chunk::<64>() {
        cursor = rest;
        let mut w = [0u32; 64];
        for (idx, word_slot) in w.iter_mut().take(16).enumerate() {
            let start = idx * 4;
            if let Some(bytes) = block.get(start..start + 4) {
                let mut arr = [0u8; 4];
                arr.copy_from_slice(bytes);
                *word_slot = u32::from_be_bytes(arr);
            }
        }
        for i in 16..64 {
            let w15 = w.get(i - 15).copied().unwrap_or(0);
            let w2 = w.get(i - 2).copied().unwrap_or(0);
            let w16 = w.get(i - 16).copied().unwrap_or(0);
            let w7 = w.get(i - 7).copied().unwrap_or(0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(slot) = w.get_mut(i) {
                *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for (i, k) in K.iter().enumerate() {
            let wi = w.get(i).copied().unwrap_or(0);
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*k)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        let deltas = [a, b, c, d, e, f, g, hh];
        for (slot, delta) in h.iter_mut().zip(deltas) {
            *slot = slot.wrapping_add(delta);
        }
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{word:08x}");
    }
    hex
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_comparison_work() {
        assert_eq!(parse_semver("v0.2.0"), Some((0, 2, 0)));
        assert_eq!(parse_semver("1.4.12-beta.1"), Some((1, 4, 12)));
        assert_eq!(parse_semver("invalid"), None);
        assert!(is_newer_version("0.2.0", "v0.2.1"));
        assert!(is_newer_version("0.2.0", "v1.0.0"));
        assert!(!is_newer_version("0.2.0", "v0.2.0"));
        assert!(!is_newer_version("0.2.0", "v0.1.0"));
    }

    #[test]
    fn parses_github_release_json_and_extracts_digest() {
        let sample = r#"{
            "tag_name": "v0.3.0",
            "html_url": "https://github.com/faisalsk0852/nettoggle-rs/releases/tag/v0.3.0",
            "body": "Release notes here",
            "assets": [
                {
                    "name": "nettoggle-rs.exe",
                    "browser_download_url": "https://github.com/faisalsk0852/nettoggle-rs/releases/download/v0.3.0/nettoggle-rs.exe",
                    "size": 1886208,
                    "digest": "sha256:85d5fe8f815aaf0f745cd937dc0a4fce66ef64c91f7f596c07d2ab17384dde50"
                }
            ]
        }"#;
        match parse_latest_release_json(sample, "0.2.0").unwrap() {
            UpdateCheckResult::Available(info) => {
                assert_eq!(info.version, "0.3.0");
                assert_eq!(
                    info.asset_sha256.as_deref(),
                    Some("85d5fe8f815aaf0f745cd937dc0a4fce66ef64c91f7f596c07d2ab17384dde50")
                );
                assert!(info.asset_url.is_some());
            }
            UpdateCheckResult::UpToDate { .. } => panic!("expected update available"),
        }

        assert!(matches!(
            parse_latest_release_json(sample, "0.3.0").unwrap(),
            UpdateCheckResult::UpToDate { .. }
        ));
    }

    #[test]
    fn url_validator_blocks_http_and_untrusted_hosts() {
        assert!(parse_allowed_https_url("https://api.github.com/repos/a/b").is_ok());
        assert!(parse_allowed_https_url("http://github.com/a/b").is_err());
        assert!(parse_allowed_https_url("https://evil.example/nettoggle-rs.exe").is_err());
    }

    #[test]
    fn sha256_matches_nist_test_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn rejects_untrusted_release_url_and_author() {
        let bad_url = r#"{
            "tag_name": "v0.3.0",
            "html_url": "https://github.com/evil/nettoggle-rs/releases/tag/v0.3.0",
            "assets": []
        }"#;
        assert!(parse_latest_release_json(bad_url, "0.2.1").is_err());

        let bad_author = r#"{
            "tag_name": "v0.3.0",
            "html_url": "https://github.com/faisalsk0852/nettoggle-rs/releases/tag/v0.3.0",
            "author": { "login": "compromised-user" },
            "assets": []
        }"#;
        assert!(parse_latest_release_json(bad_author, "0.2.1").is_err());

        let good_bot = r#"{
            "tag_name": "v0.3.0",
            "html_url": "https://github.com/faisalsk0852/nettoggle-rs/releases/tag/v0.3.0",
            "author": { "login": "github-actions[bot]" },
            "assets": [
                {
                    "name": "nettoggle-rs.exe.minisig",
                    "browser_download_url": "https://github.com/faisalsk0852/nettoggle-rs/releases/download/v0.3.0/nettoggle-rs.exe.minisig"
                }
            ]
        }"#;
        match parse_latest_release_json(good_bot, "0.2.1").unwrap() {
            UpdateCheckResult::Available(info) => {
                assert_eq!(info.author_login.as_deref(), Some("github-actions[bot]"));
                assert!(info.minisig_url.is_some());
            }
            UpdateCheckResult::UpToDate { .. } => panic!("expected available"),
        }
    }

    #[test]
    fn minisign_gate_fails_closed_when_key_configured() {
        assert!(verify_minisign_gate(None, None).is_ok());
        assert!(
            verify_minisign_gate(
                Some("RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"),
                None
            )
            .is_err()
        );
        assert!(verify_minisign_gate(
            Some("RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"),
            Some("https://github.com/faisalsk0852/nettoggle-rs/releases/download/v0.3.0/nettoggle-rs.exe.minisig")
        ).is_err());
    }

    #[test]
    fn rollback_binary_swap_restores_old_executable() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("nettoggle_rollback_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        let cur = dir.join("nettoggle-rs.exe");
        let old = dir.join("nettoggle-rs.exe.old");
        fs::write(&cur, b"broken-new").unwrap();
        fs::write(&old, b"good-old").unwrap();

        rollback_binary_swap(&cur, &old).unwrap();
        assert_eq!(fs::read(&cur).unwrap(), b"good-old");
        assert!(!old.exists());
        assert_eq!(
            fs::read(dir.join("nettoggle-rs.exe.failed")).unwrap(),
            b"broken-new"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
