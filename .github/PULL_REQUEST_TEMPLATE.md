## Summary
Describe what changed and why.

Related issue(s): #

## Verification
- [ ] `cargo check --all-targets`
- [ ] `cargo clippy --lib --bins`
- [ ] `cargo test`
- [ ] `cargo build --release`
- [ ] If touching `--features encrypted-proxy`: `cargo test --features encrypted-proxy`

## Safety & Privacy Checklist
- [ ] No `.unwrap()`, `.expect()`, or `panic!()` added outside `#[cfg(test)]`
- [ ] Any new `unsafe` block has an adjacent `// SAFETY:` comment
- [ ] Tests do not mutate live host DNS, ICS, or network adapters
- [ ] Any attached screenshots have personal/public IPv6 prefixes redacted
