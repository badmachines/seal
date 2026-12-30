# seal

Agent-safe CLI for **SOPS + `age`** secrets, **1Password (`op`)** sealing, and scoped runtime environment injection.

## Why `seal`

- **Zero secrets in LLM context or argv:** Secrets are read over `stdin`, hidden TTY prompts, or `op read`, scrubbed from memory via `zeroize`, and passed only via `sops --value-stdin` or child process environment injection.
- **Zero-decryption metadata for agents:** `seal keys` and `seal verify` inspect encrypted SOPS JSON/YAML bundles without requiring an `age` private key.
- **Idempotent Git diffs:** `seal set` and `seal deliver` decrypt once and skip unchanged values so bundles stay byte-identical when nothing changed.
- **Strict environment guardrails:** `seal run` strips `SOPS_*`, `AGE_*`, `INFISICAL_*`, and `SEAL_*` from inherited environments, rejects reserved or session/loader/interpreter variable names (`PATH`, `HOME`, `LD_PRELOAD`, `DYLD_*`, `NODE_OPTIONS`, `PYTHONPATH`, `XDG_*`, etc.), refuses cross-profile key collisions, and delegates to the host root broker (`/usr/local/sbin/sops-workspace-run`) when running against host broker profiles.

## Commands

```sh
# List host broker profiles (/etc/sops-access/policy.json) or repo bundles
seal list
seal list --bundles --repo /path/to/repo

# Inspect secret key names only (zero decryption, safe for agents)
seal keys umami
seal keys secrets/profiles/app.sops.json --json

# Set or rotate a key from stdin, a file, or hidden TTY prompt (creates bundle if new)
printf '%s' "$VALUE" | seal set secrets/profiles/app.sops.json API_TOKEN --stdin
seal set secrets/profiles/app.sops.json API_TOKEN --value-file ./secret.tmp
seal set secrets/profiles/app.sops.json API_TOKEN

# Import directly from 1Password (`op read`) into a SOPS bundle without touching disk
seal import-op secrets/profiles/app.sops.json API_TOKEN "op://Vault/Item/credential"

# Deliver `{ "bundle": { "KEY": "value" } }` JSON from stdin (e.g. `tofu output -json deliveries`)
tofu output -json deliveries | seal deliver

# Remove a key from an existing bundle
seal unset secrets/profiles/app.sops.json OLD_TOKEN --if-exists

# Verify encryption, sops.mac, and `.sops.yaml` age recipients across all bundles (no decryption)
seal verify

# Check local tools (sops, age, op), `.sops.yaml`, and host broker policy
seal check

# Execute a command with scoped secrets (delegates to host root broker or decrypts local bundle)
seal run my-profile -- ./script.sh
seal run --bundle secrets/profiles/app.sops.json -- ./script.sh

# Generate shell completions (bash, zsh, fish, powershell)
seal completions zsh
```

All commands accept `--json` for machine-readable output.

## Installation

`seal` is a public, standalone single binary with zero runtime dependencies (just `sops` and optionally `op`).

### 1. One-line checksum-verified installer (Linux & macOS, `x86_64` / `arm64`)

```sh
curl -fsSL https://raw.githubusercontent.com/badmachines/seal/main/install.sh | sh
```

Pin a version or custom directory:

```sh
curl -fsSL https://raw.githubusercontent.com/badmachines/seal/main/install.sh | SEAL_VERSION=v0.1.0 SEAL_INSTALL_DIR=/usr/local/bin sh
```

### 2. Via `mise` (recommended for pinned team & CI setups)

```sh
mise use -g github:badmachines/seal@0.1.0
```

### 3. Via `cargo`

```sh
cargo install --git https://github.com/badmachines/seal.git --tag v0.1.0 --locked
```

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
```

## License

MIT
