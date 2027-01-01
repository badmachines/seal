---
name: seal
description: >-
  Agent-safe CLI for managing SOPS + age encrypted secret bundles, sealing
  secrets from 1Password (`op`), verifying recipients and cross-environment
  parity, and injecting scoped runtime environments via `seal run`. Use when
  inspecting secret key names, comparing bundles, setting/unsetting/delivering
  or importing secrets, rekeying against `.sops.yaml`, generating age keys into
  1Password, or running a command with scoped secrets. Prefer zero-decryption
  commands (`list`, `keys`, `diff`, `verify`, `check`) before decrypting. Do
  not use to read raw `.env` files, print plaintext secret values, export
  secrets into an interactive shell, or manage non-SOPS secret stores.
---

# seal

`seal` manages SOPS + `age` encrypted bundles (`.sops.json`, `.sops.yaml`,
`.sops.yml`), 1Password (`op`) secret sealing, and scoped runtime injection
without exposing secret values to argv, stdout, stderr, or LLM context. Run
`seal --help` or `seal <command> --help` to confirm exact flags on the
installed binary; `seal --skill` prints this document verbatim.

## Security Invariants

- **Never put secrets in argv, CLI positional args, or remote command lines:**
  Pass secret values only via `--stdin`, `--value-file`, `import-op`,
  `deliver`, env vars, or hidden TTY prompts — never as positional args to
  `ssh`, `docker exec`, or subcommands (e.g., a Postgres URL with
  `?sslmode=verify-full` in an `ssh` arg triggers remote `zsh` glob failure
  and echoes the full password to stderr/transcripts, and leaks via `ps` and
  shell/sudo logs). Keep `ssh`, `sh -c`, and `bash -c` hard-denied under
  secret brokers.
- **Never read raw secret material:** Do not open `.env` files, raw `age`
  private key files (`keys.txt`), or decrypted dumps.
- **Inspect without decrypting first:** `list`, `keys`, `diff`, `verify`,
  `check`, `keygen`, `update`, `completions`, and `--skill` require no `age`
  private key.
- **Scope injection to one command:** Invoke `seal run` per command, never for
  an interactive shell. Use `--only KEY1,KEY2` in local bundle mode for least
  privilege.
- **Strict environment guardrails:** `seal run` strips `SOPS_*`, `AGE_*`,
  `INFISICAL_*`, `SEAL_*`, and `OP_*` (`OP_SERVICE_ACCOUNT_TOKEN`,
  `OP_CONNECT_TOKEN`, `OP_SESSION_*`) on both broker and local paths, rejects
  cross-source key collisions, and forbids reserved or session/loader/runtime
  vars (`PATH`, `HOME`, `LD_PRELOAD`, `DYLD_*`, `NODE_OPTIONS`, `PYTHONPATH`,
  `XDG_*`, etc.).

## Orient First

```sh
seal check --json   # tools (sops/age/op), active key source, configs, broker policy
seal verify --json  # encryption, sops.mac, .sops.yaml recipients, .seal.toml parity
```

## Command Quick Reference

| Command | Purpose | Decrypts? |
|---|---|---|
| `seal check` | Verify `sops`/`age`/`op`, active age key source, `OP_SERVICE_ACCOUNT_TOKEN`, user config, `.sops.yaml`, `.seal.toml`, broker policy | No |
| `seal init [--mode op\|file\|ambient\|broker\|repo] [...]` | Write `~/.config/seal/config.toml`, bootstrap repo IaC (`--mode repo`), or (as root with `--mode broker --user <USER>`) bootstrap `/etc/seal/broker.toml` + `visudo`-checked sudoers | No |
| `seal broker <check\|list\|run\|exec\|set\|unset\|deliver>` | Root-gated broker: validate/list `/etc/seal/broker.toml`, run policy-allowlisted commands with privilege drop, or opt-in controller writes (`allow_write = true`) | `run`/`exec`/writes |
| `seal list [--bundles]` | List host broker profiles (default) or repo SOPS bundles (`--bundles`) | No |
| `seal keys <bundle\|profile>` | Print secret key names only for a bundle path or broker profile | No |
| `seal diff <left> <right>` | Compare key names between two bundles/profiles (exits non-zero on drift) | No |
| `seal verify [--strict] [--secrets-dir <dir>] [--require-recipient <key>] [paths...]` | Check encryption, `sops.mac`, `.sops.yaml` recipients, `.seal.toml` parity, and (with `--strict`) stray files/symlinks + 100% encrypted nested leaves | No |
| `seal set <bundle> <KEY> [--stdin \| --value-file <path>] [--raw]` | Encrypt and write a key (creates new bundle if absent; idempotent) | Existing only |
| `seal import-op <bundle> <KEY> <op://vault/item/field>` | Pipe a 1Password secret directly into a bundle without touching disk | Existing only |
| `seal deliver` | Read `{ "bundle": { "KEY": "value" } }` JSON from stdin into existing bundles (idempotent) | Yes |
| `seal unset <bundle> <KEY> [--if-exists]` | Remove a key from an existing bundle | Yes |
| `seal rekey [paths...]` | Re-encrypt data keys for bundles drifted from `.sops.yaml` (idempotent) | Drifted only |
| `seal keygen --op-vault <VAULT> --op-title <TITLE>` | Generate X25519 `age` keypair in zeroized RAM into 1Password (prints public key + `op_ref`) | No |
| `seal run <bundle\|profile[,...]> [--only K1,K2] -- <cmd...>` | Run command with scoped env from a positional bundle path or host broker profile(s) (delegates to `seal broker run` when `/etc/seal/broker.toml` exists) | Local / broker |
| `seal run --bundle <path> [--bundle ...] [--only K1,K2] -- <cmd...>` | Decrypt one or more local bundles in memory and exec command with scoped env | Yes |
| `seal update [--check] [--version <TAG>]` | Check for or install a checksum-verified release update (refuses to mutate mise/Homebrew/Cargo installs) | No |
| `seal completions <bash\|zsh\|fish\|powershell>` | Print shell completion script | No |
| `seal --skill` | Print this embedded `SKILL.md` to stdout and exit (no disk/tool/init access) | No |

**Global flags:** `--json` (structured stdout on inspection/mutation commands;
disables interactive prompts), `--repo <path>` (`SEAL_REPO`), `--age-key-file`
(`SEAL_AGE_KEY_FILE`), `--age-key-op-ref` (`SEAL_AGE_KEY_OP_REF`),
`--user-config` (`SEAL_CONFIG`), `--policy` (`SEAL_POLICY`), `--broker`
(`SEAL_BROKER`), `--sops-bin` (`SEAL_SOPS_BIN`), `--op-bin` (`SEAL_OP_BIN`).

## Age Key Resolution (5-Tier Precedence)

Applies to commands that decrypt an existing bundle (`set`, `unset`,
`import-op`, `deliver`, `rekey`, `run <bundle>` / `run --bundle`):

1. **Explicit CLI/env flags:** `--age-key-file` / `SEAL_AGE_KEY_FILE` or
   `--age-key-op-ref` / `SEAL_AGE_KEY_OP_REF` (mutually exclusive).
2. **Repository `.seal.toml`:** First matching `[[keys]]` `path_regex` for the
   repo-relative bundle path (`op read` cached zeroized in RAM per invocation,
   case-insensitively across bundles).
3. **User config `~/.config/seal/config.toml`:** `op` (optional fallback
   `op_ref`; strict — returns a config error if no rule or default `op_ref`
   matches rather than falling through to ambient), `file`, or `ambient`.
4. **Ambient `sops` env:** `SOPS_AGE_KEY_CMD`, `SOPS_AGE_KEY`,
   `SOPS_AGE_KEY_FILE`, or default SOPS `keys.txt`.
5. **Unconfigured:** Prompts interactively on a TTY to run `seal init`; fails
   fast with `NotInitialized` in non-TTY or `--json` mode before reading any
   secret input.

Zero-decryption commands, `set` creating a brand-new bundle, and broker
`seal run <profile>` never require key initialization.

## Repo Config Conventions

### `.seal.toml` (optional, non-secret, repo root)

**TOML ordering requirement:** Top-level `parity = [...]` MUST appear **before**
any `[[keys]]` array-of-tables headers. Keys placed after `[[keys]]` attach to
that table entry and fail validation.

```toml
parity = [
  ["secrets/staging.sops.json", "secrets/prod.sops.json"],
]

[[keys]]
path_regex = "^secrets/staging\\.sops\\.json$"
op_ref = "op://platform-staging/sops-age-key/private key"
```

### `.sops.yaml`

Supports `age` comma-separated recipients, `key_groups`, and YAML anchors
(`&alias` / `*alias`). `seal` cryptographically validates all Bech32 `age`
recipients (classic X25519, PQ, and hardware plugins) and rejects/redacts any
accidental private key material.

## Agent & CI Patterns

- **Non-TTY `NotInitialized` handling:** Agents and CI runners have no TTY, so
  decrypting commands fail fast with `seal is not initialized` instead of
  hanging. Fix by passing `--age-key-op-ref` / `--age-key-file`, adding a
  `.seal.toml` rule, running `seal init --mode <op|file|ambient> ...`
  non-interactively, or setting `SOPS_AGE_KEY*`.
- **Headless 1Password + `OP_*` stripping:** Export `OP_SERVICE_ACCOUNT_TOKEN`
  for non-interactive `op` decryption (`seal check` reports
  `op-service-account set|unset`). `seal run` strips all `OP_*` variables from
  the child environment so 1Password credentials never reach the executed
  command.
- **Idempotent automation (`set`, `deliver`, `rekey`):** Safe to re-run in
  pipelines — unchanged secret values and up-to-date bundles are skipped so Git
  diffs stay byte-identical:
  ```sh
  tofu output -json deliveries | seal deliver --json
  seal rekey --json
  seal verify --json
  ```
- **Deterministic exit codes:** `diff` exits non-zero on key drift; `verify`
  exits non-zero on encryption, MAC, recipient, or parity failure; `check`
  exits non-zero only when `sops` is missing (broken `.sops.yaml`/`.seal.toml`
  are reported in `sops_config.ok`/`seal_config.ok` while exiting `0`).

## Full Org & Infrastructure Recipe

Onboard any client repo in 5 versioned steps (`https://github.com/badmachines/seal/blob/main/blueprint/RECIPE.md`):

1. `seal init --mode repo` (generates `.sops.yaml`, `.seal.toml`, `mise.toml`, `secrets/.gitkeep`, PR gate)
2. `uses: badmachines/seal/.github/workflows/reusable-verify.yml@v0.8.2` (6-line zero-secret PR gate)
3. `uses: badmachines/seal/.github/workflows/reusable-infra-apply.yml@v0.8.2` (protected-env CI apply; SA or 1Password OIDC)
4. `source = "git::https://github.com/badmachines/seal.git//modules/tofu-tailscale-ops-ssh?ref=v0.8.2"` (Tailscale ACL)
5. `sudo /usr/local/bin/seal init --mode broker --user dev` (optional Track C host broker + `mcp-proxy`)
