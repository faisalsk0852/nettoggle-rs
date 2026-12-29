# NetToggle RS

A lightweight, single-binary Windows utility (**GUI + System Tray + CLI**) written in Rust.

[![version](https://img.shields.io/github/v/release/faisalsk0852/nettoggle-rs?label=version&color=2e6f40)](https://github.com/faisalsk0852/nettoggle-rs/releases/latest)
[![downloads](https://img.shields.io/github/downloads/faisalsk0852/nettoggle-rs/total?label=downloads&color=5b6472)](https://github.com/faisalsk0852/nettoggle-rs/releases)
[![Stars](https://img.shields.io/github/stars/faisalsk0852/nettoggle-rs?style=social)](https://github.com/faisalsk0852/nettoggle-rs/stargazers)
[![Windows tests](https://img.shields.io/github/actions/workflow/status/faisalsk0852/nettoggle-rs/ci.yml?branch=main&label=Windows%20tests)](https://github.com/faisalsk0852/nettoggle-rs/actions/workflows/ci.yml)
[![license](https://img.shields.io/github/license/faisalsk0852/nettoggle-rs?label=license&color=5b6472)](LICENSE)
[![community standards](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fapi.github.com%2Frepos%2Ffaisalsk0852%2Fnettoggle-rs%2Fcommunity%2Fprofile&query=%24.health_percentage&suffix=%25&label=community%20standards&color=3f6a52)](https://github.com/faisalsk0852/nettoggle-rs/community)

Manage network adapters, switch DNS profiles, configure Internet Connection Sharing (ICS), bounce wedged adapters, flush DNS, and monitor link drops from one standalone executable.

- **Single standalone executable (~2.0 MB)** — zero Electron, zero WebView2, zero external assets.
- **Native Windows 10/11 UI** — Common Controls v6, Per-Monitor DPI v2 scaling, embedded icon, WCAG 2.2 AA contrast & focus rings across owner-drawn controls, and event-driven IP Helper callbacks (`NotifyIpInterfaceChange` / `NotifyUnicastIpAddressChange`) with zero polling CPU usage.
- **Encrypted DNS, Mixing & Validated Latency (v0.2.1)** — Native Windows 11 **DoH (DNS over HTTPS)** via `DNS_INTERFACE_SETTINGS3` (with `Strict` bootstrap reachability pre-flight), **DoT (DNS over TLS)** via `netsh dnsclient` on Windows 11 24H2+ / build 26100+ (`Off`, `Auto`, `On (Fallback)`, `Strict`), **category filters** (`All`, `Ad-Block`, `Family`, `Encrypted`, `Custom`), **sortable Ping column**, **two-step `1`/`2` provider mixing (`Mix 1/2` + `Swap 1↔2`)**, and strictly validated UDP/53 query latency testing (random TXID, sender IP+port, echoed question check, bounded retries).
- **Hardened & reversible (v0.2.1)** — Atomic pre-change snapshots (`last.json`), an **immutable initial backup (`initial.json`, never overwritten)**, confined elevation boundary (zero caller-supplied snapshot paths across UAC), GitHub Releases updater with origin verification (`html_url` + author login), `.minisig` gate readiness, and automatic `.old` crash rollback, active-uplink default-route warning (`--dry-run` honored), and partial-failure ICS rollback.
- **Least privilege** — Runs inspection, GUI, tray rendering, and link monitoring as a standard user; prompts for UAC elevation (`runas`) only on mutating actions.

---

## Screenshots

### Network Adapters
Live link status, speed, IPv4/IPv6 addresses, gateways, active DNS servers, DNS mode (`DHCP` vs `Static`), one-click DNS apply, and guarded **Restart Adapter** (disable → configurable wait → re-enable without clearing profiles or networks).

![NetToggle RS — Network Adapters](docs/screenshots/adapters.png)

### DNS Profiles (Categories / Sorting / Mix 1/2 / DoH / DoT / Latency)
Organize profiles with category filter chips (**All**, **Ad-Block**, **Family**, **Encrypted**, **Custom**), click the **PING** header to sort fastest-first, combine two providers in two clicks via **Mix 1/2** + **Swap 1↔2**, configure native Windows 11 **DoH** URLs and Windows 11 24H2+ **DoT** hostnames (`netsh dnsclient`), run UDP/53 **Test Ping** / **Test All Pings** checks, and use **Save & Apply** with explicit target adapter labeling.

![NetToggle RS — DNS Profiles](docs/screenshots/dns-profiles.png)

### Internet Sharing (ICS)
Pair a public (internet-facing) adapter and private (shared LAN/USB/hotspot) adapter via COM `INetSharingManager`, with automatic rollback if the second step fails.

![NetToggle RS — Internet Sharing (ICS)](docs/screenshots/ics.png)

### Snapshots & Settings
Inspect and restore both your last pre-change snapshot (`last.json`) and your immutable first-run backup (`initial.json`), configure the adapter restart wait delay, link notifications, and auto-revert timer, open config or logs, and create a Desktop shortcut in one click.

![NetToggle RS — Snapshots & Settings](docs/screenshots/settings.png)

---

## Setup Guide (Windows 10 / 11)

### Step 1 — Get the app

**Option A: Download the ready-to-run executable**
1. Open the [Releases](https://github.com/faisalsk0852/nettoggle-rs/releases) page (or build from source below).
2. Download `nettoggle-rs.exe` and place it in a permanent folder, for example `C:\Tools\NetToggle\nettoggle-rs.exe`.

> **SmartScreen note:** Because this open-source build is not commercially code-signed yet, Windows SmartScreen may show *"Windows protected your PC"*. Click **More info → Run anyway** (or build from source yourself below).

**Option B: Build from source**
Requires **Rust 1.85+** on Windows 10/11 (MSVC or MinGW-w64 GNU toolchain; on GNU targets `windres` embeds the icon and Common Controls v6 manifest automatically):

```powershell
git clone https://github.com/faisalsk0852/nettoggle-rs.git
cd nettoggle-rs
cargo test
cargo build --release
```

The standalone release binary is created at `target\release\nettoggle-rs.exe` (`opt-level = "s"`, `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"`).

---

### Step 2 — Launch (no CLI needed)

1. Double-click `nettoggle-rs.exe` — the Dashboard window opens immediately with **no console window**.
2. Go to **Snapshots & Settings → Create Desktop Shortcut** to place a `NetToggle RS` shortcut on your Desktop.
3. Optional auto-start on login: press `Win + R`, type `shell:startup`, and copy the `NetToggle RS` shortcut there (add `--minimized` to the shortcut Target if you want it to start hidden in the tray).

**Tray icon controls:**
- **Left-click** the system tray icon (check the `^` overflow arrow near the clock) to reopen the Dashboard.
- **Right-click** the tray icon for quick access to **Open NetToggle RS...**, per-adapter DNS pickers, **Restart Adapter**, **Internet Sharing (ICS)**, **Flush DNS Cache**, **Restore Last Snapshot**, **Restore Initial Backup**, **Reload Config**, **Open Config**, **View Logs**, and **Quit**.
- **Icon colors:** Green = primary link Up · Amber = Up with ICS active · Red = primary link Down · Slate = no non-loopback adapters.
- Clicking `X` on the Dashboard **hides it to the tray** so link-drop monitoring keeps running. Opening the shortcut while it is already running brings the existing window to the front (single-instance guard).

---

### Step 3 — Common tasks

#### Add, edit, mix, or remove a custom DNS profile
1. Open the **DNS Profiles** tab.
2. Filter profiles with **All**, **Ad-Block**, **Family**, **Encrypted**, or **Custom**, and click **PING** to sort fastest-first.
3. Click a **Quick-fill** button (**AdGuard**, **Family**, **Cloudflare**, **Quad9**, **Google**), select a row to edit, click **+ New**, or toggle **Mix 1/2** to pick primary (`1`) and alternate (`2`) servers from two different static providers (**Swap 1↔2** reverses their order).
4. Enter a **Profile key** (lowercase letters, digits, `-`, or `_`), **Display name**, **Mode** (`Static` or `DHCP`), comma-separated **IPv4** / optional **IPv6** servers, optional Windows 11 **DoH** mode + URL (`https://…`), and optional Windows 11 24H2+ **DoT** mode + hostname (e.g., `dns.quad9.net` or `dns.quad9.net:853`).
5. Click **Save** to persist to `%APPDATA%\NetToggle\config.toml`, or **Save & Apply** to validate, save atomically, and apply directly to the adapter shown in **Applies to:** above the button bar.
6. Click **Test Ping** (or **Test All Pings**) to measure validated UDP/53 query RTT on a background thread and persist the latest result in the **Ping** column.

> **DoH / DoT build note:** Native DoH uses `DNS_INTERFACE_SETTINGS3` on Windows 11 (and runs a reachability bootstrap pre-flight against the target resolver before applying `Strict` DoH). Native DoT uses `netsh dnsclient` (`dothost=`) and requires **Windows 11 24H2 (build 26100+)** or Windows Server 2025. On older Windows builds without support, `Auto` / `On (Fallback)` fall back with a warning, while `Strict` returns an error instead of leaking plaintext DNS.

> **Optional `encrypted-proxy` feature:** For future DoQ/DoH3 local encrypted DNS proxy work without bloating the default binary, an opt-in Cargo feature scaffold (`cargo build --features encrypted-proxy`) provides `src/proxy.rs` (loopback validation, port-53 availability check, stub listener, and guaranteed snapshot rollback on drop). Full QUIC/HTTP3 wire transport is not bundled in the default release binary.

#### Restore your previous or original DNS settings
- **Last snapshot:** Click **Restore Snapshot** in the top header bar, **Snapshots & Settings → Restore Last Snapshot**, or tray menu → **Restore Last Snapshot**.
- **Initial backup (never overwritten):** Click **Snapshots & Settings → Restore Initial Backup** (or tray menu → **Restore Initial Backup**).

#### Toggle Internet Connection Sharing (ICS)
1. Ensure you have **two distinct adapters** (e.g., Wi-Fi + USB Ethernet) and the Windows `SharedAccess` service is enabled.
2. Open the **Internet Sharing (ICS)** tab, choose **Public Adapter** (internet source) and **Private Adapter** (share target), and click **Enable Sharing**.
3. Click **Disable ICS** to clear sharing cleanly from all adapters.

#### Restart a wedged adapter
1. Select the adapter on the **Network Adapters** tab and click **Restart Adapter** (this performs a disable → wait → re-enable bounce, *not* Windows Network Reset — it does not clear saved profiles or unmanaged networks).
2. Configure the wait delay (**Restart wait delay**, default `800` ms, range `100–30000` ms) in **Snapshots & Settings**.
3. If the adapter carries the active default route, NetToggle RS asks for confirmation first and monitors link recovery up to the configured **Auto-revert timeout** (default `15` seconds).

---

## Configuration File

Profiles and preferences are stored in `%APPDATA%\NetToggle\config.toml` (template: [config.example.toml](config.example.toml)).

```toml
[general]
debounce_ms = 350
restart_wait_ms = 800
reset_revert_timeout_secs = 15
confirm_active_uplink_reset = true
notify_on_link_drop = true
notify_on_link_up = false
log_level = "info"
snapshot_path = ""

[profiles.adguard]
display_name = "AdGuard DNS (Ad-Blocker)"
mode = "static"
ipv4 = ["94.140.14.14", "94.140.15.15"]
ipv6 = ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"]
doh_mode = "auto_fallback"
doh_template = "https://dns.adguard-dns.com/dns-query"
dot_mode = "off"
dot_host = "dns.adguard-dns.com"
```

You can edit this file directly (click **Open Config File**, then **Reload Config** in the tray menu) or manage everything from the GUI.

---

## CLI Reference (Optional)

When invoked from PowerShell or Command Prompt with flags, NetToggle RS attaches to the parent console:

```powershell
.\nettoggle-rs.exe --status                         # Formatted adapter, DNS, and ICS table
.\nettoggle-rs.exe --status --json                  # JSON output (add --all for loopback)
.\nettoggle-rs.exe --watch                          # Debounced live link/IP change stream
.\nettoggle-rs.exe --test-dns                        # Measure UDP/53 RTT for all static profiles
.\nettoggle-rs.exe --test-dns adguard                # Measure UDP/53 RTT for one profile
.\nettoggle-rs.exe --dry-run --apply-dns Ethernet cloudflare
.\nettoggle-rs.exe --dry-run --ics-disable
.\nettoggle-rs.exe --dry-run --restart-adapter Ethernet   # (--reset-adapter also works as alias)
.\nettoggle-rs.exe --restore-snapshot
.\nettoggle-rs.exe --restore-initial                 # Restore immutable initial.json backup
.\nettoggle-rs.exe --flush-dns
.\nettoggle-rs.exe --check-update                    # Check GitHub Releases for updates
.\nettoggle-rs.exe --minimized                      # Start hidden in the system tray
```

---

## Troubleshooting

- **UAC prompt on DNS / ICS / Reset:** Normal when running as a standard user. Only that single mutation runs elevated; the GUI and tray remain unprivileged.
- **ICS says `SharedAccess` is unavailable:** Open `services.msc`, locate **Internet Connection Sharing (ICS)** (`SharedAccess`), set Startup type to *Manual* or *Automatic*, and retry. Virtual switches (Hyper-V/WSL) may conflict with ICS on the same adapter.
- **Changes made in `config.toml` aren't showing up:** Right-click the tray icon → **Reload Config**.
- **Logs location:** `%APPDATA%\NetToggle\logs\nettoggle.log` (or click **Open Logs Folder**).

---

## Architecture

```text
src/
  main.rs       # CLI flags, AttachConsole fallback, single-instance guard, GUI/tray launch
  lib.rs        # Module exports
  traits.rs     # Pure domain types, NetworkBackend trait, DryRunBackend, EventDebouncer
  config.rs     # Pure TOML loader, validator, atomic saver, DoH/latency persistence
  snapshot.rs   # Pure pre-change snapshots, immutable initial backup, diffing, rollback planner
  dns_ping.rs   # Pure-stdlib validated RFC 1035 UDP/53 latency tester & DoH bootstrap check
  proxy.rs      # Opt-in (`--features encrypted-proxy`) loopback DoQ/DoH3 proxy scaffold & rollback guard
  adapters.rs   # IP Helper enumeration + NotifyIpInterfaceChange / Unicast listeners
  dns.rs        # Get/SetInterfaceDnsSettings (v1 + v3 DoH), netsh dnsclient DoT (24H2+), flush
  ics.rs        # COM INetSharingManager isolated on a dedicated MTA worker thread
  system.rs     # SetupAPI adapter bounce recovery, UAC elevation, single-instance & shortcut helpers
  gui.rs        # Native Win32 double-buffered modern dashboard GUI
  tray.rs       # Tray icon, dynamic menu, worker dispatch, and balloon notifications
  updater.rs    # WinHTTP GitHub Releases checker with pure-Rust SHA-256 self-update
```

## License

Licensed under the [MIT License](LICENSE) — Copyright (c) 2026 SK Faisal Ahamed.
