# badmachines/seal

Standalone Rust (Edition 2024) CLI and library for SOPS + `age` secrets, 1Password sealing, and scoped runtime injection.

## Architecture

- `src/model.rs` — Guarded domain types (`SecretName`, `ProfileName`, `OpReference`, redacted `ZeroizeOnDrop` `SecretValue`, `UnsetMode`, structured output types).
- `src/error.rs` — Structured `SealError` enum; error messages must never embed secret values.
- `src/policy.rs` — Canonical `RepoRoot` / `RepoBundlePath` symlink-safe containment, `.sops.yaml` creation rule parser (`age` CSV and `key_groups`), host broker `policy.json` loader, and bundle discovery.
- `src/sops.rs` — `SopsRunner` trait + `ProcessSops` implementation (`--disable-version-check`, `--config`, stdin-only secret transfer, zeroized buffers, sanitized stderr) and zero-decryption metadata inspector.
- `src/onepassword.rs` — `OpRunner` trait + `ProcessOp` wrapper around `op read --no-newline` with zeroized buffers and sanitized stderr.
- `src/ops.rs` — Core sans-IO / mockable operations (`list`, `keys`, `set`, `unset`, `import-op`, `deliver`, `verify`, `doctor`, `merge_local_bundles`) with atomic bundle creation.
- `src/exec.rs` — Scoped execution (`RunTarget`) via host root broker (`sudo -n`) or local in-memory bundle decryption (`CommandExt::exec` on Unix), stripping reserved secret-broker variables on both paths.
- `src/cli.rs` & `src/main.rs` — Private `clap` v4 CLI module inside the binary crate (`libseal` stays CLI-free) and stdout/stderr formatting.

## Security Invariants

- Never pass secret values in process `argv`, never print secret values to stdout/stderr, and never include secrets in error messages or `Debug` impls.
- Keep this repository completely free of hostnames, private keys, or organization-specific infrastructure paths.
- Keep library code (`src/*.rs` excluding `main.rs`) free of direct stdout/stderr printing (`print_stdout` / `print_stderr` lints enforced).

## Checks

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
