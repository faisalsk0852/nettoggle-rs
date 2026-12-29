//! Pure TOML configuration loader and validator for NetToggle RS.
//!
//! Reads user-defined DNS profiles and general preferences from
//! `%APPDATA%\NetToggle\config.toml` without invoking any Windows APIs.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::traits::{
    DnsConfig, DnsProfile, DohMode, DohSettings, DotMode, DotSettings, normalize_guid,
};

/// Minimum permitted notification debounce window in milliseconds.
pub const MIN_DEBOUNCE_MS: u64 = 50;
/// Maximum permitted notification debounce window in milliseconds.
pub const MAX_DEBOUNCE_MS: u64 = 5_000;
/// Default pause between disabling and re-enabling an adapter during a restart.
pub const DEFAULT_RESTART_WAIT_MS: u64 = 800;
/// Minimum permitted restart wait delay in milliseconds.
pub const MIN_RESTART_WAIT_MS: u64 = 100;
/// Maximum permitted restart wait delay in milliseconds.
pub const MAX_RESTART_WAIT_MS: u64 = 30_000;

const fn default_restart_wait_ms() -> u64 {
    DEFAULT_RESTART_WAIT_MS
}

/// Errors produced when locating, reading, parsing, or validating `config.toml`.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to determine the user configuration directory (`%APPDATA%`).
    #[error("Could not determine configuration path: {0}")]
    MissingAppData(&'static str),
    /// Failed to read configuration file from disk.
    #[error("Failed to read config file `{path}`: {source}")]
    Io {
        /// Path that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// TOML syntax or schema deserialization error.
    #[error("Failed to parse TOML configuration: {0}")]
    Parse(#[from] toml::de::Error),
    /// Semantic validation failure on a configuration field or profile.
    #[error("Invalid configuration value for `{field}`: {detail}")]
    Validation {
        /// Dotted field path or profile name.
        field: String,
        /// Human-readable reason the value was rejected.
        detail: String,
    },
    /// Requested profile key was not defined in configuration.
    #[error("DNS profile `{name}` was not found in configuration")]
    ProfileNotFound {
        /// Profile key requested by caller.
        name: String,
    },
}

/// General runtime preferences parsed from `[general]`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneralConfig {
    /// Debounce window (milliseconds) for coalescing rapid interface/IP notifications.
    pub debounce_ms: u64,
    /// Delay (milliseconds) between disabling and re-enabling an adapter during Restart Adapter.
    #[serde(default = "default_restart_wait_ms")]
    pub restart_wait_ms: u64,
    /// Optional auto-revert timeout (seconds) when bouncing the active uplink adapter (`0` disables).
    pub reset_revert_timeout_secs: u64,
    /// Whether to require confirmation before resetting the active uplink adapter.
    pub confirm_active_uplink_reset: bool,
    /// Whether to show desktop notifications on link drops.
    pub notify_on_link_drop: bool,
    /// Whether to show desktop notifications on link recovery.
    pub notify_on_link_up: bool,
    /// Default tracing log level filter.
    pub log_level: String,
    /// Optional custom path for the pre-mutation state snapshot JSON file.
    pub snapshot_path: String,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            debounce_ms: 350,
            restart_wait_ms: DEFAULT_RESTART_WAIT_MS,
            reset_revert_timeout_secs: 15,
            confirm_active_uplink_reset: true,
            notify_on_link_drop: true,
            notify_on_link_up: false,
            log_level: "info".to_owned(),
            snapshot_path: String::new(),
        }
    }
}

/// Validated DNS profile definition stored in [`AppConfig`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProfileSpec {
    /// Human-readable display label for tray menus and tables.
    pub display_name: String,
    /// DNS mode and IPv4/IPv6 server lists.
    pub config: DnsConfig,
    /// Optional Windows 11 native DoH settings.
    #[serde(default)]
    pub doh: DohSettings,
    /// Optional Windows 11 24H2+ native DoT (`netsh dnsclient`) settings.
    #[serde(default)]
    pub dot: DotSettings,
    /// Optional category label for grouping/filtering (e.g. `Ad-Block`, `Family`, `General`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Most recent measured DNS query round-trip latency in milliseconds (`None` if untested).
    #[serde(default)]
    pub last_latency_ms: Option<u32>,
    /// Unix timestamp in seconds when `last_latency_ms` was recorded.
    #[serde(default)]
    pub last_latency_tested_unix: Option<u64>,
}

impl ProfileSpec {
    /// Converts this specification into a [`DnsProfile`] keyed by `name`.
    pub fn to_dns_profile(&self, name: impl Into<String>) -> DnsProfile {
        DnsProfile {
            name: name.into(),
            config: self.config.clone(),
            doh: self.doh.clone(),
            dot: self.dot.clone(),
        }
    }
}

/// Optional ICS quick-pair preset defined in `[[ics_presets]]`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IcsPreset {
    /// Human-readable label shown in the ICS tray submenu.
    pub name: String,
    /// Normalized GUID of the public internet-facing adapter.
    pub public_adapter_guid: String,
    /// Normalized GUID of the private shared adapter.
    pub private_adapter_guid: String,
}

/// Validated NetToggle RS application configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppConfig {
    /// General runtime preferences.
    pub general: GeneralConfig,
    /// Named DNS profiles indexed by lowercase key.
    pub profiles: BTreeMap<String, ProfileSpec>,
    /// Optional ICS sharing presets.
    pub ics_presets: Vec<IcsPreset>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAppConfig {
    #[serde(default)]
    general: GeneralConfig,
    #[serde(default)]
    profiles: BTreeMap<String, RawProfile>,
    #[serde(default)]
    ics_presets: Vec<IcsPreset>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    #[serde(default)]
    display_name: String,
    mode: String,
    #[serde(default)]
    ipv4: Vec<String>,
    #[serde(default)]
    ipv6: Vec<String>,
    #[serde(default, skip_serializing_if = "is_doh_off")]
    doh_mode: DohMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    doh_template: Option<String>,
    #[serde(default, skip_serializing_if = "is_dot_off")]
    dot_mode: DotMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dot_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_latency_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_latency_tested_unix: Option<u64>,
}

const fn is_doh_off(mode: &DohMode) -> bool {
    matches!(mode, DohMode::Off)
}

const fn is_dot_off(mode: &DotMode) -> bool {
    matches!(mode, DotMode::Off)
}

impl Default for AppConfig {
    fn default() -> Self {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "dhcp".to_owned(),
            ProfileSpec {
                display_name: "Automatic (DHCP)".to_owned(),
                config: DnsConfig::Dhcp,
                doh: DohSettings::default(),
                dot: DotSettings::default(),
                category: None,
                last_latency_ms: None,
                last_latency_tested_unix: None,
            },
        );
        profiles.insert(
            "cloudflare".to_owned(),
            ProfileSpec {
                display_name: "Cloudflare (1.1.1.1)".to_owned(),
                config: DnsConfig::Static {
                    ipv4: vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)],
                    ipv6: vec![
                        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
                        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001),
                    ],
                },
                doh: DohSettings {
                    mode: DohMode::Auto,
                    template: Some("https://cloudflare-dns.com/dns-query".to_owned()),
                },
                dot: DotSettings {
                    mode: DotMode::Off,
                    host: Some("one.one.one.one".to_owned()),
                },
                category: None,
                last_latency_ms: None,
                last_latency_tested_unix: None,
            },
        );
        profiles.insert(
            "quad9".to_owned(),
            ProfileSpec {
                display_name: "Quad9 Filtered (9.9.9.9)".to_owned(),
                config: DnsConfig::Static {
                    ipv4: vec![Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(149, 112, 112, 112)],
                    ipv6: vec![
                        Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe),
                        Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0x9),
                    ],
                },
                doh: DohSettings {
                    mode: DohMode::Auto,
                    template: Some("https://dns.quad9.net/dns-query".to_owned()),
                },
                dot: DotSettings {
                    mode: DotMode::Off,
                    host: Some("dns.quad9.net".to_owned()),
                },
                category: None,
                last_latency_ms: None,
                last_latency_tested_unix: None,
            },
        );
        profiles.insert(
            "google".to_owned(),
            ProfileSpec {
                display_name: "Google Public DNS (8.8.8.8)".to_owned(),
                config: DnsConfig::Static {
                    ipv4: vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(8, 8, 4, 4)],
                    ipv6: vec![
                        Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
                        Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844),
                    ],
                },
                doh: DohSettings {
                    mode: DohMode::Auto,
                    template: Some("https://dns.google/dns-query".to_owned()),
                },
                dot: DotSettings {
                    mode: DotMode::Off,
                    host: Some("dns.google".to_owned()),
                },
                category: None,
                last_latency_ms: None,
                last_latency_tested_unix: None,
            },
        );
        Self {
            general: GeneralConfig::default(),
            profiles,
            ics_presets: Vec::new(),
        }
    }
}

impl AppConfig {
    /// Parses and validates TOML configuration from a UTF-8 string.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let parsed: RawAppConfig = toml::from_str(raw)?;
        validate_raw_config(parsed)
    }

    /// Reads, parses, and validates a configuration file at `path`.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&content)
    }

    /// Loads `path` if it exists; otherwise returns [`AppConfig::default`].
    pub fn load_or_default(path: &Path) -> Result<Self, ConfigError> {
        if path.exists() {
            Self::load_from_path(path)
        } else {
            Ok(Self::default())
        }
    }

    /// Looks up a DNS profile by key (case-insensitive).
    pub fn get_profile(&self, name: &str) -> Result<DnsProfile, ConfigError> {
        let key = name.trim().to_ascii_lowercase();
        let spec = self
            .profiles
            .get(&key)
            .ok_or_else(|| ConfigError::ProfileNotFound {
                name: name.trim().to_owned(),
            })?;
        Ok(spec.to_dns_profile(key))
    }

    /// Returns the configured snapshot path override, or `None` if unset.
    pub fn snapshot_path_override(&self) -> Option<PathBuf> {
        let trimmed = self.general.snapshot_path.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(PathBuf::from(trimmed))
        }
    }

    /// Serializes this configuration into clean, validated TOML text.
    pub fn to_toml_string(&self) -> Result<String, ConfigError> {
        let mut profiles = BTreeMap::new();
        for (key, spec) in &self.profiles {
            let raw = match &spec.config {
                DnsConfig::Dhcp => RawProfile {
                    display_name: spec.display_name.clone(),
                    mode: "dhcp".to_owned(),
                    ipv4: Vec::new(),
                    ipv6: Vec::new(),
                    doh_mode: DohMode::Off,
                    doh_template: None,
                    dot_mode: DotMode::Off,
                    dot_host: None,
                    category: spec.category.clone(),
                    last_latency_ms: spec.last_latency_ms,
                    last_latency_tested_unix: spec.last_latency_tested_unix,
                },
                DnsConfig::Static { ipv4, ipv6 } => RawProfile {
                    display_name: spec.display_name.clone(),
                    mode: "static".to_owned(),
                    ipv4: ipv4.iter().map(ToString::to_string).collect(),
                    ipv6: ipv6.iter().map(ToString::to_string).collect(),
                    doh_mode: spec.doh.mode,
                    doh_template: spec.doh.template.clone(),
                    dot_mode: spec.dot.mode,
                    dot_host: spec.dot.host.clone(),
                    category: spec.category.clone(),
                    last_latency_ms: spec.last_latency_ms,
                    last_latency_tested_unix: spec.last_latency_tested_unix,
                },
            };
            profiles.insert(key.clone(), raw);
        }

        let serializable = RawAppConfig {
            general: self.general.clone(),
            profiles,
            ics_presets: self.ics_presets.clone(),
        };
        let body =
            toml::to_string_pretty(&serializable).map_err(|err| ConfigError::Validation {
                field: "config".to_owned(),
                detail: err.to_string(),
            })?;
        Ok(format!(
            "# NetToggle RS configuration\n# Managed via the NetToggle RS GUI or edited directly.\n\n{body}"
        ))
    }

    /// Persists this configuration atomically (temp file in same directory, flush, sync, rename).
    pub fn save_atomic(&self, path: &Path) -> Result<(), ConfigError> {
        let text = self.to_toml_string()?;
        // Round-trip validate before touching disk.
        let _ = Self::from_toml_str(&text)?;

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
            path: parent.to_path_buf(),
            source,
        })?;

        let stem = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.toml");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temp_path = parent.join(format!(".{stem}.tmp.{}.{nanos}", std::process::id()));

        let write_result = (|| -> Result<(), std::io::Error> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)?;
            file.write_all(text.as_bytes())?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(source) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(ConfigError::Io {
                path: temp_path,
                source,
            });
        }
        if let Err(source) = fs::rename(&temp_path, path) {
            let _ = fs::remove_file(&temp_path);
            return Err(ConfigError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
        Ok(())
    }

    /// Validates and inserts or updates a DNS profile by key (returning the normalized key).
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_profile(
        &mut self,
        raw_key: &str,
        display_name: &str,
        mode: &str,
        ipv4_raw: &str,
        ipv6_raw: &str,
        doh_mode: DohMode,
        doh_template_raw: &str,
        dot_mode: DotMode,
        dot_host_raw: &str,
    ) -> Result<String, ConfigError> {
        let key = normalize_profile_key(raw_key)?;
        let prev_category = self.profiles.get(&key).and_then(|p| p.category.clone());
        let prev_latency = self
            .profiles
            .get(&key)
            .map(|p| (p.last_latency_ms, p.last_latency_tested_unix));
        let doh_template = {
            let trimmed = doh_template_raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        };
        let dot_host = {
            let trimmed = dot_host_raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        };
        let raw_profile = RawProfile {
            display_name: display_name.trim().to_owned(),
            mode: mode.trim().to_owned(),
            ipv4: split_ip_entries(ipv4_raw),
            ipv6: split_ip_entries(ipv6_raw),
            doh_mode,
            doh_template,
            dot_mode,
            dot_host,
            category: prev_category,
            last_latency_ms: prev_latency.and_then(|(ms, _)| ms),
            last_latency_tested_unix: prev_latency.and_then(|(_, ts)| ts),
        };
        let mut spec = validate_profile(&key, raw_profile)?;
        if let Some(prev) = self.profiles.get(&key)
            && prev.config != spec.config
        {
            // Clear stale latency when the target server IPs change.
            spec.last_latency_ms = None;
            spec.last_latency_tested_unix = None;
        }
        self.profiles.insert(key.clone(), spec);
        Ok(key)
    }

    /// Updates the stored DNS query latency result for an existing profile.
    pub fn set_profile_latency(
        &mut self,
        key: &str,
        latency_ms: Option<u32>,
        tested_unix: u64,
    ) -> Result<(), ConfigError> {
        let norm = key.trim().to_ascii_lowercase();
        let spec = self
            .profiles
            .get_mut(&norm)
            .ok_or_else(|| ConfigError::ProfileNotFound {
                name: key.trim().to_owned(),
            })?;
        spec.last_latency_ms = latency_ms;
        spec.last_latency_tested_unix = Some(tested_unix);
        Ok(())
    }

    /// Removes a DNS profile by key, refusing to delete the last remaining profile.
    pub fn remove_profile(&mut self, key: &str) -> Result<(), ConfigError> {
        let normalized = key.trim().to_ascii_lowercase();
        if !self.profiles.contains_key(&normalized) {
            return Err(ConfigError::ProfileNotFound {
                name: key.trim().to_owned(),
            });
        }
        if self.profiles.len() <= 1 {
            return Err(ConfigError::Validation {
                field: "profiles".to_owned(),
                detail: "cannot delete the last remaining DNS profile".to_owned(),
            });
        }
        self.profiles.remove(&normalized);
        Ok(())
    }
}

/// Validates and normalizes a DNS profile key (`a-z`, `0-9`, `-`, `_`).
pub fn normalize_profile_key(raw: &str) -> Result<String, ConfigError> {
    let key = raw.trim().to_ascii_lowercase();
    if key.is_empty() {
        return Err(ConfigError::Validation {
            field: "profile_key".to_owned(),
            detail: "profile key must not be empty".to_owned(),
        });
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(ConfigError::Validation {
            field: "profile_key".to_owned(),
            detail: "use only letters, digits, hyphens (-), or underscores (_)".to_owned(),
        });
    }
    Ok(key)
}

fn split_ip_entries(raw: &str) -> Vec<String> {
    raw.split([',', ';', ' ', '\t', '\r', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Returns `%APPDATA%\NetToggle\config.toml`.
pub fn default_config_path() -> Result<PathBuf, ConfigError> {
    let appdata = env::var_os("APPDATA").ok_or(ConfigError::MissingAppData(
        "APPDATA environment variable is not set",
    ))?;
    Ok(PathBuf::from(appdata).join("NetToggle").join("config.toml"))
}

fn validate_raw_config(raw: RawAppConfig) -> Result<AppConfig, ConfigError> {
    validate_general(&raw.general)?;

    if raw.profiles.is_empty() {
        return Err(ConfigError::Validation {
            field: "profiles".to_owned(),
            detail: "at least one DNS profile must be defined".to_owned(),
        });
    }

    let mut profiles = BTreeMap::new();
    for (raw_key, raw_profile) in raw.profiles {
        let key = raw_key.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Err(ConfigError::Validation {
                field: "profiles".to_owned(),
                detail: "profile key must not be empty".to_owned(),
            });
        }
        if profiles.contains_key(&key) {
            return Err(ConfigError::Validation {
                field: format!("profiles.{raw_key}"),
                detail: format!("duplicate profile key `{key}` after lowercasing"),
            });
        }
        let spec = validate_profile(&key, raw_profile)?;
        profiles.insert(key, spec);
    }

    let mut ics_presets = Vec::with_capacity(raw.ics_presets.len());
    for (idx, preset) in raw.ics_presets.into_iter().enumerate() {
        ics_presets.push(validate_ics_preset(idx, preset)?);
    }

    Ok(AppConfig {
        general: raw.general,
        profiles,
        ics_presets,
    })
}

fn validate_general(general: &GeneralConfig) -> Result<(), ConfigError> {
    if !(MIN_DEBOUNCE_MS..=MAX_DEBOUNCE_MS).contains(&general.debounce_ms) {
        return Err(ConfigError::Validation {
            field: "general.debounce_ms".to_owned(),
            detail: format!(
                "must be between {MIN_DEBOUNCE_MS} and {MAX_DEBOUNCE_MS} ms (got {})",
                general.debounce_ms
            ),
        });
    }
    if !(MIN_RESTART_WAIT_MS..=MAX_RESTART_WAIT_MS).contains(&general.restart_wait_ms) {
        return Err(ConfigError::Validation {
            field: "general.restart_wait_ms".to_owned(),
            detail: format!(
                "must be between {MIN_RESTART_WAIT_MS} and {MAX_RESTART_WAIT_MS} ms (got {})",
                general.restart_wait_ms
            ),
        });
    }

    let level = general.log_level.trim().to_ascii_lowercase();
    if !["error", "warn", "info", "debug", "trace"].contains(&level.as_str()) {
        return Err(ConfigError::Validation {
            field: "general.log_level".to_owned(),
            detail: format!(
                "unsupported log level `{}`; expected error, warn, info, debug, or trace",
                general.log_level
            ),
        });
    }
    Ok(())
}

fn validate_profile(key: &str, raw: RawProfile) -> Result<ProfileSpec, ConfigError> {
    let display_name = if raw.display_name.trim().is_empty() {
        key.to_owned()
    } else {
        raw.display_name.trim().to_owned()
    };

    let mode = raw.mode.trim().to_ascii_lowercase();
    let config = match mode.as_str() {
        "dhcp" => {
            if !raw.ipv4.is_empty() || !raw.ipv6.is_empty() {
                return Err(ConfigError::Validation {
                    field: format!("profiles.{key}"),
                    detail: "DHCP profile must not specify ipv4 or ipv6 servers".to_owned(),
                });
            }
            DnsConfig::Dhcp
        }
        "static" => {
            let mut ipv4 = Vec::with_capacity(raw.ipv4.len());
            for entry in raw.ipv4 {
                let parsed =
                    entry
                        .trim()
                        .parse::<Ipv4Addr>()
                        .map_err(|_| ConfigError::Validation {
                            field: format!("profiles.{key}.ipv4"),
                            detail: format!("invalid IPv4 address `{entry}`"),
                        })?;
                if parsed.is_unspecified() {
                    return Err(ConfigError::Validation {
                        field: format!("profiles.{key}.ipv4"),
                        detail: "unspecified address `0.0.0.0` is not valid as a DNS server"
                            .to_owned(),
                    });
                }
                if !ipv4.contains(&parsed) {
                    ipv4.push(parsed);
                }
            }

            let mut ipv6 = Vec::with_capacity(raw.ipv6.len());
            for entry in raw.ipv6 {
                let parsed =
                    entry
                        .trim()
                        .parse::<Ipv6Addr>()
                        .map_err(|_| ConfigError::Validation {
                            field: format!("profiles.{key}.ipv6"),
                            detail: format!("invalid IPv6 address `{entry}`"),
                        })?;
                if parsed.is_unspecified() {
                    return Err(ConfigError::Validation {
                        field: format!("profiles.{key}.ipv6"),
                        detail: "unspecified address `::` is not valid as a DNS server".to_owned(),
                    });
                }
                if !ipv6.contains(&parsed) {
                    ipv6.push(parsed);
                }
            }

            if ipv4.is_empty() && ipv6.is_empty() {
                return Err(ConfigError::Validation {
                    field: format!("profiles.{key}"),
                    detail: "static profile must define at least one IPv4 or IPv6 DNS server"
                        .to_owned(),
                });
            }
            DnsConfig::Static { ipv4, ipv6 }
        }
        other => {
            return Err(ConfigError::Validation {
                field: format!("profiles.{key}.mode"),
                detail: format!("expected `dhcp` or `static`, got `{other}`"),
            });
        }
    };

    let doh = validate_doh(key, &config, raw.doh_mode, raw.doh_template.as_deref())?;
    let dot = validate_dot(key, &config, raw.dot_mode, raw.dot_host.as_deref())?;
    let category = raw
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    Ok(ProfileSpec {
        display_name,
        config,
        doh,
        dot,
        category,
        last_latency_ms: raw.last_latency_ms,
        last_latency_tested_unix: raw.last_latency_tested_unix,
    })
}

/// Filter category identifiers used in the DNS Profiles UI.
pub const PROFILE_CATEGORIES: &[&str] = &["All", "Ad-Block", "Family", "Encrypted", "Custom"];

/// Infers a clean display category for a DNS profile when no explicit category is configured.
pub fn infer_profile_category(
    key: &str,
    display_name: &str,
    config: &DnsConfig,
    doh: &DohSettings,
    dot: &DotSettings,
) -> &'static str {
    match config {
        DnsConfig::Dhcp => "DHCP",
        DnsConfig::Static { ipv4, ipv6 } => {
            let k = key.to_ascii_lowercase();
            let d = display_name.to_ascii_lowercase();
            let has_text = |needle: &str| k.contains(needle) || d.contains(needle);
            let is_local = (!ipv4.is_empty()
                && ipv4
                    .iter()
                    .all(|ip| ip.is_private() || ip.is_loopback() || ip.is_link_local()))
                || (!ipv6.is_empty()
                    && ipv4.is_empty()
                    && ipv6
                        .iter()
                        .all(|ip| ip.is_loopback() || ip.is_unique_local()));
            if is_local || has_text("local") || has_text("pihole") || has_text("pi-hole") {
                "Local"
            } else if has_text("family") || has_text("adult") || has_text("kids") {
                "Family"
            } else if has_text("adguard")
                || has_text("ad-block")
                || has_text("adblock")
                || has_text("ads")
                || has_text("nextdns")
                || has_text("controld")
            {
                "Ad-Block"
            } else if has_text("mix") {
                "Custom"
            } else if doh.mode != DohMode::Off || dot.mode != DotMode::Off {
                "Encrypted"
            } else if has_text("cloudflare")
                || has_text("google")
                || has_text("quad9")
                || has_text("opendns")
            {
                "General"
            } else {
                "Custom"
            }
        }
    }
}

/// Returns the effective display category for a profile (explicit override if set, else inferred).
pub fn profile_category<'a>(key: &str, spec: &'a ProfileSpec) -> &'a str {
    if let Some(ref cat) = spec.category
        && !cat.trim().is_empty()
    {
        return cat.trim();
    }
    infer_profile_category(key, &spec.display_name, &spec.config, &spec.doh, &spec.dot)
}

/// Returns `true` if a profile matches the selected category filter chip.
pub fn profile_matches_filter(key: &str, spec: &ProfileSpec, filter: &str) -> bool {
    let f = filter.trim();
    if f.is_empty() || f.eq_ignore_ascii_case("All") {
        return true;
    }
    if f.eq_ignore_ascii_case("Encrypted") {
        return spec.doh.mode != DohMode::Off || spec.dot.mode != DotMode::Off;
    }
    let cat = profile_category(key, spec);
    if f.eq_ignore_ascii_case("Custom") {
        return cat.eq_ignore_ascii_case("Custom") || cat.eq_ignore_ascii_case("Local");
    }
    cat.eq_ignore_ascii_case(f)
}

/// Combines the first DNS server from `primary` and the first from `alternate` (deduplicated).
///
/// If `primary` or `alternate` is DHCP, servers from that side are omitted.
pub fn build_mixed_servers(
    primary: &DnsConfig,
    alternate: &DnsConfig,
) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let mut ipv4 = Vec::with_capacity(2);
    let mut ipv6 = Vec::with_capacity(2);
    for cfg in [primary, alternate] {
        if let DnsConfig::Static {
            ipv4: v4s,
            ipv6: v6s,
        } = cfg
        {
            if let Some(&first_v4) = v4s.first()
                && !ipv4.contains(&first_v4)
            {
                ipv4.push(first_v4);
            }
            if let Some(&first_v6) = v6s.first()
                && !ipv6.contains(&first_v6)
            {
                ipv6.push(first_v6);
            }
        }
    }
    (ipv4, ipv6)
}

/// Swaps the first two addresses in comma/whitespace-separated IPv4 and IPv6 lists.
pub fn swap_primary_alternate(ipv4_raw: &str, ipv6_raw: &str) -> (String, String) {
    fn swap_list(raw: &str) -> String {
        let mut items = split_ip_entries(raw);
        if items.len() >= 2 {
            items.swap(0, 1);
        }
        items.join(", ")
    }
    (swap_list(ipv4_raw), swap_list(ipv6_raw))
}

fn validate_dot(
    key: &str,
    config: &DnsConfig,
    mode: DotMode,
    raw_host: Option<&str>,
) -> Result<DotSettings, ConfigError> {
    let host = raw_host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if matches!(config, DnsConfig::Dhcp) {
        if mode != DotMode::Off || host.is_some() {
            return Err(ConfigError::Validation {
                field: format!("profiles.{key}.dot_mode"),
                detail: "DHCP profiles cannot configure custom DoT settings".to_owned(),
            });
        }
        return Ok(DotSettings::default());
    }

    if let Some(ref h) = host
        && !is_valid_dot_host(h)
    {
        return Err(ConfigError::Validation {
            field: format!("profiles.{key}.dot_host"),
            detail: format!(
                "DoT host `{h}` must be a hostname with optional :port (e.g. dns.quad9.net or dns.quad9.net:853)"
            ),
        });
    }

    if mode.requires_host() && host.is_none() {
        return Err(ConfigError::Validation {
            field: format!("profiles.{key}.dot_host"),
            detail: format!(
                "DoT mode `{}` requires a hostname (e.g. one.one.one.one)",
                mode.label()
            ),
        });
    }

    Ok(DotSettings { mode, host })
}

/// Validates a DoT hostname with optional `:port` (`1..=65535`).
pub fn is_valid_dot_host(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains("://") || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    let (host, port_opt) = match trimmed.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (trimmed, None),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }
    if let Some(p) = port_opt {
        let Ok(port) = p.parse::<u16>() else {
            return false;
        };
        if port == 0 {
            return false;
        }
    }
    true
}

/// Normalizes a DoT hostname to `host:port` (appending `:853` when no port is given).
pub fn normalize_dot_host(raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    if !is_valid_dot_host(trimmed) {
        return Err(ConfigError::Validation {
            field: "dot_host".to_owned(),
            detail: format!("invalid DoT host `{trimmed}`"),
        });
    }
    if trimmed.contains(':') {
        Ok(trimmed.to_ascii_lowercase())
    } else {
        Ok(format!("{}:853", trimmed.to_ascii_lowercase()))
    }
}

fn validate_doh(
    key: &str,
    config: &DnsConfig,
    mode: DohMode,
    raw_template: Option<&str>,
) -> Result<DohSettings, ConfigError> {
    let template = raw_template
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if matches!(config, DnsConfig::Dhcp) {
        if mode != DohMode::Off || template.is_some() {
            return Err(ConfigError::Validation {
                field: format!("profiles.{key}.doh_mode"),
                detail: "DHCP profiles cannot configure custom DoH settings".to_owned(),
            });
        }
        return Ok(DohSettings::default());
    }

    if let Some(ref url) = template
        && !is_valid_doh_template(url)
    {
        return Err(ConfigError::Validation {
            field: format!("profiles.{key}.doh_template"),
            detail: format!(
                "DoH template `{url}` must start with `https://` and have no whitespace"
            ),
        });
    }

    if mode.requires_template() && template.is_none() {
        return Err(ConfigError::Validation {
            field: format!("profiles.{key}.doh_template"),
            detail: format!(
                "DoH mode `{}` requires an `https://` template URL",
                mode.label()
            ),
        });
    }

    Ok(DohSettings { mode, template })
}

/// Returns `true` if `url` is a syntactically plausible HTTPS DoH URI template.
pub fn is_valid_doh_template(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.starts_with("https://")
        && trimmed.len() > "https://a".len()
        && !trimmed.chars().any(char::is_whitespace)
}

fn validate_ics_preset(index: usize, preset: IcsPreset) -> Result<IcsPreset, ConfigError> {
    let field_prefix = format!("ics_presets[{index}]");
    let name = preset.name.trim().to_owned();
    if name.is_empty() {
        return Err(ConfigError::Validation {
            field: format!("{field_prefix}.name"),
            detail: "preset name must not be empty".to_owned(),
        });
    }
    let public_adapter_guid =
        normalize_guid(&preset.public_adapter_guid).map_err(|err| ConfigError::Validation {
            field: format!("{field_prefix}.public_adapter_guid"),
            detail: err.to_string(),
        })?;
    let private_adapter_guid =
        normalize_guid(&preset.private_adapter_guid).map_err(|err| ConfigError::Validation {
            field: format!("{field_prefix}.private_adapter_guid"),
            detail: err.to_string(),
        })?;
    if public_adapter_guid == private_adapter_guid {
        return Err(ConfigError::Validation {
            field: field_prefix,
            detail: "public and private adapter GUIDs must be distinct".to_owned(),
        });
    }
    Ok(IcsPreset {
        name,
        public_adapter_guid,
        private_adapter_guid,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_config_strictly() {
        let raw = include_str!("../config.example.toml");
        let cfg = AppConfig::from_toml_str(raw).unwrap();
        assert_eq!(cfg.general.debounce_ms, 350);
        assert_eq!(cfg.general.reset_revert_timeout_secs, 15);
        assert!(cfg.profiles.contains_key("dhcp"));
        assert!(cfg.profiles.contains_key("cloudflare"));
        assert!(cfg.profiles.contains_key("quad9"));
        assert!(cfg.profiles.contains_key("google"));
        assert!(cfg.profiles.contains_key("local-pihole"));
        assert_eq!(cfg.get_profile("CloudFlare").unwrap().name, "cloudflare");
    }

    #[test]
    fn rejects_invalid_profiles_and_unknown_fields() {
        let bad_static = r#"
[profiles.empty]
mode = "static"
ipv4 = []
ipv6 = []
"#;
        assert!(matches!(
            AppConfig::from_toml_str(bad_static),
            Err(ConfigError::Validation { .. })
        ));

        let dhcp_with_ip = r#"
[profiles.dhcp]
mode = "dhcp"
ipv4 = ["1.1.1.1"]
"#;
        assert!(matches!(
            AppConfig::from_toml_str(dhcp_with_ip),
            Err(ConfigError::Validation { .. })
        ));

        let bad_ipv4 = r#"
[profiles.bad]
mode = "static"
ipv4 = ["999.1.1.1"]
"#;
        assert!(matches!(
            AppConfig::from_toml_str(bad_ipv4),
            Err(ConfigError::Validation { .. })
        ));

        let unspecified = r#"
[profiles.zero]
mode = "static"
ipv4 = ["0.0.0.0"]
"#;
        assert!(matches!(
            AppConfig::from_toml_str(unspecified),
            Err(ConfigError::Validation { .. })
        ));

        let unknown_key = r#"
[general]
debounce_ms = 350
typo_key = true
[profiles.dhcp]
mode = "dhcp"
"#;
        assert!(matches!(
            AppConfig::from_toml_str(unknown_key),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn validates_duplicate_case_insensitive_keys_and_ics_presets() {
        let dup = r#"
[profiles.Home]
mode = "dhcp"
[profiles.home]
mode = "dhcp"
"#;
        assert!(matches!(
            AppConfig::from_toml_str(dup),
            Err(ConfigError::Validation { .. })
        ));

        let same_ics = r#"
[profiles.dhcp]
mode = "dhcp"
[[ics_presets]]
name = "Broken"
public_adapter_guid = "11111111-2222-3333-4444-555555555551"
private_adapter_guid = "{11111111-2222-3333-4444-555555555551}"
"#;
        assert!(matches!(
            AppConfig::from_toml_str(same_ics),
            Err(ConfigError::Validation { .. })
        ));

        let valid_ics = r#"
[profiles.dhcp]
mode = "dhcp"
[[ics_presets]]
name = "Wi-Fi to USB"
public_adapter_guid = "{11111111-2222-3333-4444-555555555551}"
private_adapter_guid = "11111111-2222-3333-4444-555555555552"
"#;
        let parsed = AppConfig::from_toml_str(valid_ics).unwrap();
        let preset = parsed.ics_presets.first().unwrap();
        assert_eq!(
            preset.public_adapter_guid,
            "11111111-2222-3333-4444-555555555551"
        );
    }

    #[test]
    fn deduplicates_dns_servers_and_validates_debounce_bounds() {
        let raw = r#"
[general]
debounce_ms = 250
log_level = "debug"
[profiles.custom]
mode = "static"
ipv4 = ["1.1.1.1", "1.1.1.1", "1.0.0.1"]
"#;
        let cfg = AppConfig::from_toml_str(raw).unwrap();
        match &cfg.get_profile("custom").unwrap().config {
            DnsConfig::Static { ipv4, ipv6 } => {
                assert_eq!(
                    ipv4,
                    &vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)]
                );
                assert!(ipv6.is_empty());
            }
            DnsConfig::Dhcp => panic!("expected static profile"),
        }

        let too_low = r#"
[general]
debounce_ms = 10
[profiles.dhcp]
mode = "dhcp"
"#;
        assert!(matches!(
            AppConfig::from_toml_str(too_low),
            Err(ConfigError::Validation { .. })
        ));
    }

    #[test]
    fn upsert_remove_and_save_atomic_roundtrip() {
        let mut cfg = AppConfig::default();
        let key = cfg
            .upsert_profile(
                "AdGuard-Family",
                "AdGuard Family",
                "static",
                "94.140.14.15, 94.140.15.16",
                "2a10:50c0::bad1:ff, 2a10:50c0::bad2:ff",
                DohMode::AutoFallback,
                "https://family.adguard-dns.com/dns-query",
                DotMode::Strict,
                "family.adguard-dns.com",
            )
            .unwrap();
        assert_eq!(key, "adguard-family");
        assert!(is_valid_dot_host("dns.quad9.net"));
        assert!(is_valid_dot_host("dns.quad9.net:853"));
        assert!(!is_valid_dot_host("https://dns.quad9.net"));
        assert!(!is_valid_dot_host("dns.quad9.net:0"));
        assert!(!is_valid_dot_host("bad host; calc"));
        assert_eq!(normalize_dot_host("DNS.Google").unwrap(), "dns.google:853");
        cfg.set_profile_latency(&key, Some(22), 1_700_000_000)
            .unwrap();

        let dir = std::env::temp_dir().join(format!(
            "nettoggle_cfg_roundtrip_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("config.toml");
        cfg.save_atomic(&path).unwrap();

        let reloaded = AppConfig::load_from_path(&path).unwrap();
        assert_eq!(reloaded, cfg);

        let mut mutable = reloaded;
        mutable.remove_profile("adguard-family").unwrap();
        assert!(!mutable.profiles.contains_key("adguard-family"));

        // Refuse removing the last remaining profile.
        let mut single = AppConfig::from_toml_str("[profiles.dhcp]\nmode = \"dhcp\"\n").unwrap();
        assert!(matches!(
            single.remove_profile("dhcp"),
            Err(ConfigError::Validation { .. })
        ));

        // Reject invalid profile keys.
        assert!(normalize_profile_key("bad name!").is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn infers_categories_filters_and_mixes_dns_providers() {
        let cfg = AppConfig::default();
        let cf = cfg.profiles.get("cloudflare").unwrap();
        let q9 = cfg.profiles.get("quad9").unwrap();
        let dhcp = cfg.profiles.get("dhcp").unwrap();
        assert_eq!(profile_category("dhcp", dhcp), "DHCP");
        assert_eq!(profile_category("cloudflare", cf), "Encrypted");
        assert!(profile_matches_filter("cloudflare", cf, "Encrypted"));
        assert!(!profile_matches_filter("dhcp", dhcp, "Encrypted"));

        let adguard = ProfileSpec {
            display_name: "AdGuard DNS (Ad-Blocker)".to_owned(),
            config: DnsConfig::Static {
                ipv4: vec![
                    Ipv4Addr::new(94, 140, 14, 14),
                    Ipv4Addr::new(94, 140, 15, 15),
                ],
                ipv6: vec![],
            },
            doh: DohSettings {
                mode: DohMode::Auto,
                template: Some("https://dns.adguard-dns.com/dns-query".to_owned()),
            },
            dot: DotSettings::default(),
            category: None,
            last_latency_ms: None,
            last_latency_tested_unix: None,
        };
        assert_eq!(profile_category("adguard", &adguard), "Ad-Block");
        assert!(profile_matches_filter("adguard", &adguard, "Ad-Block"));
        assert!(profile_matches_filter("adguard", &adguard, "Encrypted"));

        let local = ProfileSpec {
            display_name: "Local Pi-hole".to_owned(),
            config: DnsConfig::Static {
                ipv4: vec![Ipv4Addr::new(192, 168, 1, 2)],
                ipv6: vec![],
            },
            doh: DohSettings::default(),
            dot: DotSettings::default(),
            category: None,
            last_latency_ms: None,
            last_latency_tested_unix: None,
        };
        assert_eq!(profile_category("local-pihole", &local), "Local");
        assert!(profile_matches_filter("local-pihole", &local, "Custom"));

        let (v4, v6) = build_mixed_servers(&cf.config, &q9.config);
        assert_eq!(
            v4,
            vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)]
        );
        assert_eq!(
            v6,
            vec![
                Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
                Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe)
            ]
        );

        let (dup_v4, _) = build_mixed_servers(&cf.config, &cf.config);
        assert_eq!(dup_v4, vec![Ipv4Addr::new(1, 1, 1, 1)]);

        let (sw4, sw6) = swap_primary_alternate("1.1.1.1, 9.9.9.9", "2606::1111, 2620::fe");
        assert_eq!(sw4, "9.9.9.9, 1.1.1.1");
        assert_eq!(sw6, "2620::fe, 2606::1111");
    }
}
