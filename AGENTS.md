# badmachines/seal

Standalone Rust (Edition 2024) CLI and library for SOPS + `age` secrets, 1Password sealing, and scoped runtime injection.

## Architecture

- `src/age_keys.rs` — Pure-Rust X25519 key generation (`x25519-dalek` + `getrandom` + `bech32`), Bech32 recipient validation (classic X25519, PQ, tagged, and hardware `age` plugins), and zero-allocation secret-marker redaction.
- `src/atomic_fs.rs` — Shared atomic temp-file-and-rename writers (`write_file_atomic` for default umask or `0700`/`0600` private permissions, and `replace_executable_atomic` for `0755` symlink-safe executable replacement).
- `src/process.rs` — Shared subprocess execution (`run_secret_command`), version parsing, and secret-scrubbing stderr sanitization (`sanitize_stderr`) with zeroized buffers.
- `src/model.rs` — Guarded domain types (`SecretName`, `ProfileName`, `OpReference`, `OpItemSegment`, redacted `ZeroizeOnDrop` `SecretValue`, `UnsetMode`, `RekeyStatus`, structured output types).
- `src/error.rs` — Structured opaque `SealError` enum; error messages never embed secret values or raw file snippets.
- `src/policy.rs` — Canonical `RepoRoot` / `RepoBundlePath` symlink-safe containment, `.sops.yaml` creation rule parser (`age` CSV, `key_groups`, YAML anchors) with cryptographic `age` recipient validation, host broker `policy.json` loader, and bundle discovery.
- `src/config.rs` — Optional `.seal.toml` parser (`[[keys]]` per-path 1Password key rules and `parity` bundle groups), user-level `~/.config/seal/config.toml` (`UserConfig` non-secret mode preferences written atomically with `0700`/`0600` perms), and 5-tier `AgeKeyResolver` returning `ResolvedAgeKey` (or `SealError::NotInitialized`) with per-invocation zeroized in-memory caching.
- `src/sops.rs` — `SopsRunner` trait + `ProcessSops` implementation (`--disable-version-check`, `--config`, stdin-only secret transfer, deterministic `ResolvedAgeKey` env isolation stripping conflicting `SOPS_AGE_*` / SSH / `OP_*` vars, `updatekeys`) and zero-decryption metadata inspector.
- `src/onepassword.rs` — `OpRunner` trait + `ProcessOp` wrapper around `op read --no-newline` and stdin-only `op item create --format json -` (returning canonical ID-based `op://` refs and scrubbing raw response bytes).
- `src/ops.rs` — Core sans-IO / mockable operations (`list`, `keys`, `diff`, `set`, `unset`, `import-op`, `deliver`, `rekey`, `verify`, `keygen`, `doctor`, `merge_local_bundles`, `filter_secrets`) with atomic bundle creation.
- `src/exec.rs` — Scoped execution (`RunTarget`) via `seal broker` (`sudo -n <seal> broker run`) or legacy host broker, local in-memory bundle decryption (`CommandExt::exec` on Unix) with optional `--only` key allowlisting, and transparent broker write delegation (`set`/`unset`/`deliver`), stripping reserved secret-broker variables (`SOPS_*`, `AGE_*`, `INFISICAL_*`, `SEAL_*`, `OP_*`) on all paths.
- `src/broker/` — Portable root-gated secret broker (`config.rs`, `policy.rs`, `privilege.rs`, `write.rs`, `mod.rs`): strict TOML schema (`schema_version = 1`), pre-decryption command allowlist engine (`ExactBinary`, `RepoScript`, `MiseExec`, `UvRun`, hard denylist, bounded `/usr/bin/env` peeling, strict multi-profile intersection), Unix privilege separation (`initgroups`/`setgid`/`setuid`, Linux `PR_SET_DUMPABLE=0` & `PR_SET_NO_NEW_PRIVS=1`), `SUDO_USER` `--config` lock, opt-in broker writes (`[bundles] allow_write`), and `sudo seal init --mode broker` bootstrap with `visudo -cf` validation.
- `src/update.rs` — Sans-IO checksum-verified self-updater (`ReleaseFetcher` trait + `CurlFetcher` using `curl --proto =https --tlsv1.2`, pure-Rust `sha2::Sha256` verification, package-manager detection for `mise`/`homebrew`/`cargo`, safe `tar` extraction + `--version` smoke check, atomic `0755` binary replacement).
- `src/cli.rs` & `src/main.rs` — Private `clap` v4 CLI module inside the binary crate (`libseal` stays CLI-free), `seal --skill` embedded skill emitter, and stdout/stderr formatting.
- `SKILL.md` & `src/lib.rs` (`SKILL_MD`) — Embedded Agent Skill compiled into the binary via `include_str!("../SKILL.md")` and shipped in release archives.

## Security Invariants

- Never pass secret values or private keys in process `argv`, never print secret values or private keys to stdout/stderr, and never include secrets in error messages or `Debug` impls.
- Keep this repository completely free of hostnames, private keys, or organization-specific infrastructure paths.
- Keep library code (`src/*.rs` excluding `main.rs`) free of direct stdout/stderr printing (`print_stdout` / `print_stderr` lints enforced).
- Maintain zero `#[allow]` suppressions and zero C/`-sys` crate additions so static `musl` builds stay clean.

## Checks

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
```
