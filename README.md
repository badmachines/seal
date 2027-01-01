# seal

Agent-safe CLI for **SOPS + `age`** secrets, **1Password (`op`)** sealing, and scoped runtime environment injection.

## Why `seal`

- **Zero secrets in LLM context or argv:** Secrets and generated `age` private keys are handled exclusively via `stdin`, hidden TTY prompts, or `op`, scrubbed from memory via `zeroize`, and passed only via `sops --value-stdin`, `op item create -`, or child process environment injection.
- **Zero-decryption metadata for agents:** `seal keys`, `seal diff`, and `seal verify` inspect encrypted SOPS JSON/YAML bundles without requiring an `age` private key.
- **Native 1Password `age` key loading:** Load decryption keys on the fly via `--age-key-op-ref` or per-path `.seal.toml` rules with a per-invocation zeroized in-memory cache (one `op read` per key ref across multi-bundle commands).
- **Idempotent Git diffs:** `seal set`, `seal deliver`, and `seal rekey` skip unchanged values and up-to-date bundles so files stay byte-identical when nothing changed.
- **Built-in root secret broker (`seal broker`) & 1-command host bootstrap:** Bootstrap hardened Linux hosts with `sudo seal init --mode broker --user dev` (writes `/etc/seal/broker.toml` + `visudo -cf`-validated `/etc/sudoers.d/90-seal-broker`, zero custom Ruby/shell scripts). Enforces strongly-typed pre-decryption command allowlists, hard denylists, `initgroups`/`setgid`/`setuid` privilege drop, `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, and opt-in controller write delegation (`[bundles] allow_write = true`).
- **Strict environment guardrails:** `seal run` strips `SOPS_*`, `AGE_*`, `INFISICAL_*`, `SEAL_*`, and `OP_*` (`OP_SERVICE_ACCOUNT_TOKEN`, `OP_CONNECT_TOKEN`, `OP_SESSION_*`) from inherited environments on both broker and local paths, rejects reserved or session/loader/interpreter variable names (`PATH`, `HOME`, `LD_PRELOAD`, `DYLD_*`, `NODE_OPTIONS`, `PYTHONPATH`, `XDG_*`, etc.), refuses cross-profile key collisions, supports least-privilege `--only KEY1,KEY2` filtering, and automatically delegates to `seal broker` when `/etc/seal/broker.toml` is present.

## Commands

```sh
# Initialize user-level key preferences (~/.config/seal/config.toml)
seal init
seal init --mode op --op-ref "op://Platform/sops-age-key/private key"
seal init --mode file --key-file ~/.config/sops/age/keys.txt

# Bootstrap a new repository in 1 command (.sops.yaml, .seal.toml, mise.toml, PR gate)
seal init --mode repo --envs staging,prod

# Bootstrap a hardened Linux host root broker (/etc/seal/broker.toml + sudoers.d)
sudo /usr/local/bin/seal init --mode broker --user dev --host-key-file /etc/seal/age.key
sudo /usr/local/bin/seal broker check --json
sudo /usr/local/bin/seal broker list --json

# Root-gated broker execution & opt-in controller writes (`[bundles] allow_write = true`)
sudo /usr/local/bin/seal broker run --only API_TOKEN acme-staging -- ./scripts/sync.sh
sudo /usr/local/bin/seal broker exec secrets/staging/app.sops.json -- /usr/local/bin/tofu plan
printf '%s' "$VALUE" | sudo /usr/local/bin/seal broker set secrets/staging/app.sops.json API_TOKEN
sudo /usr/local/bin/seal broker unset secrets/staging/app.sops.json OLD_TOKEN --if-exists
tofu output -json deliveries | sudo /usr/local/bin/seal broker deliver --json

# List host broker profiles or repo bundles
seal list
seal list --bundles --repo /path/to/repo

# Inspect secret key names only (zero decryption, safe for agents)
seal keys acme-observability
seal keys secrets/profiles/app.sops.json --json

# Compare secret key names between two bundles or profiles (zero decryption, non-zero exit on drift)
seal diff secrets/staging.sops.json secrets/prod.sops.json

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

# Rekey drifted bundles to match `.sops.yaml` recipients (skips unchanged bundles)
seal rekey
seal rekey secrets/staging.sops.json

# Verify encryption, sops.mac, `.sops.yaml` age recipients, and `.seal.toml` parity (no decryption)
seal verify
# Strict mode: also reject stray/unencrypted files, symlinks, unencrypted nested leaves, or missing required recipients
seal verify --strict --secrets-dir secrets --require-recipient "age1..." --json

# Generate a new age X25519 keypair in zeroized RAM and store it directly in 1Password (prints only public key + op_ref)
seal keygen --op-vault Platform --op-title sops-age-key

# Check local tools (sops, age, op), active age key source, `.sops.yaml`, `.seal.toml`, and broker policy
seal check

# Execute a command with scoped secrets (positional bundle, multi-bundle, or host root broker profile)
seal run secrets/profiles/app.sops.json -- ./script.sh
seal run secrets/profiles/app.sops.json --only API_TOKEN,DB_URL -- ./script.sh
seal run --bundle secrets/base.sops.json --bundle secrets/app.sops.json -- ./script.sh
seal run my-profile -- ./script.sh

# Decrypt using an age private key stored in 1Password
seal --age-key-op-ref "op://Platform/sops-age-key/private key" run secrets/staging.sops.json -- ./script.sh

# Check for or install a checksum-verified seal update (mise/Homebrew/Cargo installs print their manager command)
seal update --check
seal update
seal update --version v0.8.2

# Generate shell completions (bash, zsh, fish, powershell)
seal completions zsh

# Print the embedded Agent Skill (SKILL.md) to stdout
seal --skill
```

All commands accept `--json` for machine-readable output.

## Optional `.seal.toml`

Repositories may include a non-secret `.seal.toml` at the repository root to map bundle paths to 1Password `age` key references and enforce cross-environment key parity during `seal verify`:

```toml
parity = [
  ["secrets/staging.sops.json", "secrets/prod.sops.json"],
]

[[keys]]
path_regex = "^secrets/staging\\.sops\\.json$"
op_ref = "op://platform-staging/sops-age-key/private key"
```

### `age` Key Resolution Precedence

For any command that decrypts an existing bundle (`set`, `unset`, `import-op`, `deliver`, `rekey`, `run <bundle>` / `run --bundle`):

1. Explicit CLI/env flags: `--age-key-file` / `SEAL_AGE_KEY_FILE` or `--age-key-op-ref` / `SEAL_AGE_KEY_OP_REF`
2. First matching repository `.seal.toml` `[[keys]]` rule for the bundle's repo-relative path (cached `op read` → `SOPS_AGE_KEY`)
3. User config `~/.config/seal/config.toml` (override via `--user-config` / `SEAL_CONFIG`): `op` (optional default `op_ref`), `file` (`age_key_file`), or `ambient`
4. Ambient `sops` environment (`SOPS_AGE_KEY_CMD`, `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE`, or existing default SOPS `keys.txt`)
5. Unconfigured: prompts interactively on a TTY to run `seal init`, or fails fast with `NotInitialized` in non-interactive / `--json` mode before prompting for any secret value.

Zero-decryption commands (`list`, `keys`, `diff`, `verify`, `check`, `keygen`, `update`, `completions`, `set` for a brand-new bundle) and broker `seal run <profile>` never prompt or require initialization.

## Installation

`seal` is a public, standalone single binary with zero runtime dependencies (just `sops` and optionally `op`).

### 1. One-line checksum-verified installer (Linux & macOS, `x86_64` / `arm64`)

```sh
curl -fsSL https://raw.githubusercontent.com/badmachines/seal/main/install.sh | sh
```

Pin a version or custom directory:

```sh
curl -fsSL https://raw.githubusercontent.com/badmachines/seal/main/install.sh | SEAL_VERSION=v0.8.2 SEAL_INSTALL_DIR=/usr/local/bin sh
```

### 2. Via `mise` (recommended for pinned team & CI setups)

```sh
mise use -g github:badmachines/seal@0.8.2
```

### 3. Via `cargo`

```sh
cargo install --git https://github.com/badmachines/seal.git --tag v0.8.2 --locked
```

### Agent Skill (`SKILL.md`)

`seal` embeds its own Agent Skill ([SKILL.md](SKILL.md)) and ships it in release archives. Print or install it directly from the binary:

```sh
seal --skill
mkdir -p ~/.agents/skills/seal && seal --skill > ~/.agents/skills/seal/SKILL.md
```

## Org & Infrastructure Adoption Blueprint

Follow the standalone [**5-Step N-Client Recipe**](blueprint/RECIPE.md) (or point any coding agent at [`blueprint/`](https://github.com/badmachines/seal/tree/main/blueprint)) to roll out the hardened SOPS + `age` + 1Password + `seal` setup across any number of client repositories with zero copy-paste boilerplate:

1. **Bootstrap the repo (Track A):** `seal init --mode repo` generates `.sops.yaml`, `.seal.toml`, `mise.toml`, `secrets/.gitkeep`, and `.github/workflows/sops-verify.yml` (verified by built-in `seal verify --strict`).
2. **PR secret gate (Track B):** 6-line caller using `badmachines/seal/.github/workflows/reusable-verify.yml@v0.8.2` (zero secrets, strict verification + full-history `gitleaks`).
3. **Protected CI infra apply (Track B):** `badmachines/seal/.github/workflows/reusable-infra-apply.yml@v0.8.2` (protected Environment, `OP_SERVICE_ACCOUNT_TOKEN` or 1Password Workload Identity OIDC, immutable `plan_sha256`, optional AES-256 plan encryption).
4. **Tailscale `ops`/`dev` SSH ACL (Track C):** 10-line OpenTofu module sourcing `git::https://github.com/badmachines/seal.git//modules/tofu-tailscale-ops-ssh?ref=v0.8.2` (CI-only or persistent controller, standalone or composition mode).
5. **Hardened Linux host broker & `mcp-proxy` (optional Track C):** `sudo /usr/local/bin/seal init --mode broker --user dev`, `/etc/seal/broker.toml` (`schema_version = 1`), 4-stage zero-lockout `ops` vs `dev` cutover runbook, and local credential-injecting Streamable HTTP `mcp-proxy` units (Caddy + `mcp-grafana`).

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
```

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
