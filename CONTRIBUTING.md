# Contributing to NetToggle RS

Thanks for helping improve **NetToggle RS**! Contributions, bug reports, UI polish, and testing across Windows 10/11 builds are welcome.

## Prerequisites

- **Windows 10 or Windows 11 (x64)**
- **Rust 1.85+** (MSVC toolchain recommended; MinGW-w64 GNU also works with `windres` for embedding the icon and manifest)

## Local Checks

Before opening a pull request, run the same checks enforced by [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

```powershell
cargo fmt -- --check
cargo check --all-targets
cargo clippy --lib --bins
cargo test
cargo test --features encrypted-proxy
cargo build --release
```

## Coding Guidelines

- **Isolate OS calls:** Keep Win32, IP Helper, SetupAPI, COM, and `netsh` calls inside platform modules (`adapters.rs`, `dns.rs`, `ics.rs`, `system.rs`, `gui.rs`, `tray.rs`, `updater.rs`); keep config, snapshot, mixing, and validation logic pure.
- **No panics in production code:** Avoid `.unwrap()`, `.expect()`, `panic!()`, and unchecked slice indexing outside `#[cfg(test)]`.
- **Document `unsafe`:** Every `unsafe` block needs an adjacent `// SAFETY:` comment explaining why its invariants hold.
- **RAII & atomic writes:** Wrap raw handles/COM objects in `Drop` guards and write user files (`config.toml`, snapshots) atomically.
- **Safe tests:** Automated tests and smoke checks must never mutate live host DNS, ICS, or network adapters — route through `DryRunBackend` or `--dry-run`.
- **Least privilege:** Keep UI, monitoring, and inspection running as a standard user; never pass caller-supplied filesystem paths across UAC elevation.

## Pull Requests

1. Fork the repository and create a branch from `main`.
2. Keep each PR focused and include unit tests for behavioral changes.
3. Redact any personal or public IPv6 addresses before attaching screenshots.
4. Fill out the checklist in the pull request template.

## Reporting Issues

- Use the **Bug Report** or **Feature Request** issue template in `.github/ISSUE_TEMPLATE/`.
- Include your Windows version/build (e.g., `winver`), NetToggle RS version, and redacted output from `nettoggle-rs.exe --status` when relevant.
