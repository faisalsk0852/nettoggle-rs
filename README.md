# NetToggle RS

A lightweight, single-binary Windows utility (GUI + System Tray + CLI) built in Rust for inspecting network adapters, switching DNS profiles, managing Internet Connection Sharing (ICS), bouncing wedged adapters, flushing DNS, and monitoring link drops.

## Highlights

- **Standalone native Windows app (~1.7 MB):** Zero Electron or WebView2 bloat. Uses native Win32 Common Controls v6, Per-Monitor DPI v2 scaling, embedded icon/manifest, and event-driven IP Helper callbacks (`NotifyIpInterfaceChange` / `NotifyUnicastIpAddressChange`) with zero polling loops.
- **GUI & System Tray (no CLI required):**
  - **Network Adapters:** Live status, link speed, IPv4/IPv6 addresses, default gateways, active DNS servers, DNS mode (`DHCP` vs `Static`), loopback toggle, one-click DNS apply, and guarded **Reset Adapter**.
  - **DNS Profiles (Add / Edit / Remove):** Manage custom IPv4/IPv6 or DHCP profiles right inside the GUI, with quick-fill buttons for AdGuard DNS (Ad-Blocker & Family), Cloudflare, Quad9, and Google. Saves atomically to `%APPDATA%\NetToggle\config.toml` and updates the tray menu immediately.
  - **Internet Sharing (ICS):** Pair Public and Private adapters via COM `INetSharingManager` on a dedicated MTA worker thread, with automatic rollback on partial failure and clear `SharedAccess` error messages.
  - **Snapshots & Settings:** Atomic pre-change snapshot backups (`%APPDATA%\NetToggle\snapshots\last.json`), one-click rollback, link-drop/recovery notification toggles, active-uplink reset confirmation, configurable auto-revert timeout, debounce window, and a **Create Desktop Shortcut** button.
- **Least privilege:** Runs inspection, GUI, tray rendering, and link-drop monitoring as a standard user. Requests UAC elevation (`runas`) only for single mutating actions.
- **Safe scripting & dry-run CLI:** Supports `--status`, `--json`, `--watch`, `--dry-run`, `--apply-dns`, `--restore-snapshot`, `--ics-enable`, `--ics-disable`, `--reset-adapter` (guarded with `--confirm-active-uplink`), and `--flush-dns`.

## Quick Start

1. Download `nettoggle-rs.exe` from the [Releases](../../releases) page (or build from source below).
2. Double-click `nettoggle-rs.exe` to open the Dashboard GUI and system tray icon — no console window appears.
   - **Left-click** the tray icon to reopen the Dashboard.
   - **Right-click** the tray icon for quick DNS, ICS, Flush DNS, Restore Snapshot, Reload Config, Open Config, View Logs, and Quit actions.
   - Closing the window (`X`) minimizes to the tray; relaunching brings the existing window to the front (single-instance guard).
3. Optional: go to **Snapshots & Settings → Create Desktop Shortcut**.

## Configuration

Profiles and preferences live at `%APPDATA%\NetToggle\config.toml` (see [config.example.toml](config.example.toml)):

```toml
[profiles.adguard]
display_name = "AdGuard DNS (Ad-Blocker)"
mode = "static"
ipv4 = ["94.140.14.14", "94.140.15.15"]
ipv6 = ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"]
```

You can add, edit, or delete profiles directly in the **DNS Profiles** tab without editing TOML by hand.

## CLI Reference

When invoked from PowerShell or Command Prompt with CLI flags, NetToggle RS attaches to the parent console:

```powershell
.\nettoggle-rs.exe --status                         # Formatted adapter, DNS, and ICS table
.\nettoggle-rs.exe --status --json                  # JSON output (add --all for loopback)
.\nettoggle-rs.exe --watch                          # Debounced live link/IP change stream
.\nettoggle-rs.exe --dry-run --apply-dns Ethernet cloudflare
.\nettoggle-rs.exe --dry-run --ics-disable
.\nettoggle-rs.exe --dry-run --reset-adapter Ethernet
.\nettoggle-rs.exe --restore-snapshot
.\nettoggle-rs.exe --flush-dns
.\nettoggle-rs.exe --minimized                      # Start hidden in the system tray
```

## Build From Source (Windows)

Requires Rust 1.85+ (recommended: latest stable) on Windows 10/11 (MSVC or MinGW-w64 GNU toolchain; `windres` embeds the icon and Common Controls v6 manifest on GNU targets).

```powershell
cargo test
cargo build --release
```

The standalone release binary is written to `target\release\nettoggle-rs.exe` (`opt-level = "s"`, `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"`).

## Architecture

```text
src/
  main.rs       # CLI flags, AttachConsole fallback, single-instance guard, GUI/tray launch
  lib.rs        # Module exports
  traits.rs     # Pure domain types, NetworkBackend trait, DryRunBackend, EventDebouncer
  config.rs     # Pure TOML loader, validator, atomic saver, profile upsert/remove
  snapshot.rs   # Pure pre-change snapshots, atomic persistence, diffing, rollback planner
  adapters.rs   # IP Helper enumeration + NotifyIpInterfaceChange / Unicast listeners
  dns.rs        # Get/SetInterfaceDnsSettings (RAII cleanup) + dynamic DnsFlushResolverCache
  ics.rs        # COM INetSharingManager isolated on a dedicated MTA worker thread
  system.rs     # SetupAPI adapter bounce recovery, UAC elevation, single-instance & shortcut helpers
  gui.rs        # Native Win32 Common Controls v6 tabbed dashboard GUI
  tray.rs       # Tray icon, dynamic menu, worker dispatch, and balloon notifications
```

## License

Licensed under the [MIT License](LICENSE) — Copyright (c) 2026 SK Faisal Ahamed.
