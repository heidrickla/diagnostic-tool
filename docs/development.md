# Development

| Item | Rule |
|---|---|
| Toolchain | Rust 1.98.1, `x86_64-pc-windows-msvc`, Visual Studio Build Tools 2022 and the Windows SDK |
| Format | `cargo fmt --all --check` |
| Lint | `cargo clippy --locked --workspace --all-targets -- -D warnings` |
| Tests | `cargo test --locked --workspace` on Windows |
| Advisories | `cargo deny check advisories bans sources`, then `cargo run --locked -p deny-patched` |
| Screenshots | `cargo xtask screenshots` after a window changes; a window that reads the PC must go through `live::reading` so the run cannot touch the machine |
| Commits | Conventional Commits: `type(scope): description`, imperative, lowercase, no trailing period |
| New checks and repairs | follow [DESIGN.md](../DESIGN.md): read-only checks run after the single Start consent; anything that changes the PC asks on its own |
