# `seal` Organization & Infrastructure Security Blueprint

> **Agent-Executable Adoption Playbook**
> Point any coding agent (or platform engineer) at
> `https://github.com/badmachines/seal/tree/main/blueprint` to audit a target
> repository or organization and adopt a hardened **SOPS + `age` + 1Password +
> `seal` + GitHub Actions + hardened Linux host** secrets architecture.

This blueprint is vendor-neutral, public-safe, and modular. Adopt only the
tracks you need:

| Track | Scope | Self-hosted servers required? |
|---|---|---|
| **Track A** | Repository secrets (`SOPS` + `age` + `seal` + `.sops.yaml` + `.seal.toml` + `mise.toml` + recipient/encryption validator) | No |
| **Track A + B** | Repo + GitHub Actions CI (`sops-verify.yml` PR gate + `infra-apply.yml` protected-Environment apply with immutable plan SHA) | No |
| **Track A + B + C** | Repo + CI + Hardened Linux hosts / agent workboxes + Tailscale SSH (`ops` vs `dev` cutover, Tailscale ACLs + `tofu test`, command-allowlisted root secret broker) | Yes |

Read [architecture.md](architecture.md) for the full threat model, key
hierarchy rationale, Secure Enclave (`age1tag1...`) details, and broker design.

---

## What Lives in Git (IaC) vs What Lives Out-of-Band

Everything declarative is committed to Git so changes are peer-reviewed,
versioned, and reproducible. Only **three** secret/hardware items ever live
out-of-band:

| Category | What Lives in Git (IaC) | What Lives Out-of-Band (Exactly 3 Items) |
|---|---|---|
| **Encrypted secrets** | `secrets/**/*.sops.{json,yaml,yml}` (AES-256-GCM encrypted values + MAC) | — |
| **Encryption policy** | `.sops.yaml` (public `age` recipients & path rules), `.seal.toml` (non-secret `op://` refs & parity pairs), `mise.toml` (pinned tools) | — |
| **CI & verification** | `.github/workflows/sops-verify.yml`, `.github/workflows/infra-apply.yml`, `scripts/verify-sops-recipients.py` | — |
| **Host & network policy** *(Track C)* | `tofu-tailscale/ops-ssh-acl.tf`, `ops-ssh-acl.tftest.hcl`, Ansible roles & `/etc/sops-access/policy.json` schema | — |
| **1. 1Password vaults** | Only non-secret `op://<VAULT>/<ITEM>/private key` references | **`<VAULT_TIER0>`** (human-only, Touch ID / interactive; holds `&recovery` and optional `&tier0`) and **`<VAULT_OPS>`** (holds `&ops` / `&ci_staging` / `&ci_prod`) |
| **2. Optional headless SA token** | — | Scoped read-only 1Password Service Account token (`OP_SERVICE_ACCOUNT_TOKEN`) granted read-only access to **`<VAULT_OPS>` ONLY** — stored in protected GitHub Environments (Track B) and/or `0400 root:root` on a controller host (Track C). **Never** granted access to `<VAULT_TIER0>`. |
| **3. Optional MacBook Secure Enclave key** | Only its public `age1tag1...` recipient in `.sops.yaml` | Non-exportable hardware private key inside macOS Secure Enclave (`age-plugin-se --recipient-type=tag`), **always paired** with the 1Password `&recovery` key for instant laptop replacement. |

> **Hard Invariant:** Zero static `AGE-SECRET-KEY-1...` private keys live on
> Linux controller disks or in GitHub Actions repository secrets.

---

## Placeholder Glossary

Replace every placeholder below before committing templates into a target repo.
Deliberate angle-bracket placeholders fail `seal verify` and
`verify-sops-recipients.py` closed so an unedited template can never slip into
production.

| Placeholder | Replace With | Example Shape |
|---|---|---|
| `<ORG>` | GitHub organization or company slug | `acme` |
| `<PROJECT>` | Repository or infrastructure project name | `acme-infra` |
| `<VAULT_TIER0>` | Human-only 1Password vault name or 26-char ID | `Infra-Tier0` |
| `<VAULT_OPS>` | Scoped automation 1Password vault name or 26-char ID | `Infra-Ops` |
| `<RECOVERY_AGE_KEY_ITEM>` | 1Password item title/ID for master recovery `age` key | `sops-recovery-age-key` |
| `<OPS_AGE_KEY_ITEM>` | 1Password item title/ID for shared operational `age` key | `sops-ops-age-key` |
| `<CI_STAGING_AGE_KEY_ITEM>` | 1Password item title/ID for staging CI `age` key | `sops-ci-staging-age-key` |
| `<CI_PROD_AGE_KEY_ITEM>` | 1Password item title/ID for prod CI `age` key | `sops-ci-prod-age-key` |
| `age1<58-char-bech32-...>` | 62-char classic X25519 `age` public key from `seal keygen` | `age1...` (62 chars) |
| `age1tag1<59-char-bech32-...>` | 67-char native tagged P-256 public key from `age-plugin-se --recipient-type=tag` | `age1tag1...` (67 chars) |
| `<ADMIN_EMAIL>` | Administrator login email for Tailscale ACL | `admin@example.com` |

---

## Agent Execution Playbook

Follow these stages in order. When running as an AI coding agent, execute every
non-secret Git/CLI step directly and pause with an explicit checklist for the
human operator whenever an out-of-band 1Password or hardware Touch ID step is
required.

### Step 0 — Audit Target Repository & Organization

Inspect the target repository before changing anything:

1. Check existing secret stores and configs:
   ```sh
   ls -la .sops.yaml .seal.toml mise.toml secrets/ .github/workflows/ 2>/dev/null || true
   ```
2. Determine adoption scope with the operator:
   - **Track A** (repo only)
   - **Track A + B** (repo + GitHub Actions CI)
   - **Track A + B + C** (repo + CI + hardened Linux hosts + Tailscale SSH)
3. Check for any committed plaintext secrets, `.env` files, or raw `age` private keys:
   ```sh
   gitleaks git --no-banner --redact .
   ```
4. Inventory existing bundles (if migrating from an existing SOPS setup) without decrypting:
   ```sh
   seal check --json
   seal list --bundles --json
   ```

### Step 1 — Out-of-Band Bootstrap (Human Operator)

Ask the human operator to perform these one-time out-of-band steps (never paste
private keys or service account tokens into chat, issues, or Git):

- [ ] **Create two 1Password vaults:**
  - `<VAULT_TIER0>`: human administrators only (interactive / Touch ID). Never attach any Service Account.
  - `<VAULT_OPS>`: scoped operational automation vault.
- [ ] **Generate `age` keypairs directly into 1Password using `seal keygen`** (keys are generated in zeroized RAM and written straight to 1Password; only the public key and `op://` reference are printed):
  ```sh
  # Tier-0 master recovery key (mandatory recipient on EVERY bundle)
  seal keygen --op-vault "<VAULT_TIER0>" --op-title "<RECOVERY_AGE_KEY_ITEM>"

  # Operational / CI keys in <VAULT_OPS>
  seal keygen --op-vault "<VAULT_OPS>" --op-title "<OPS_AGE_KEY_ITEM>"
  seal keygen --op-vault "<VAULT_OPS>" --op-title "<CI_STAGING_AGE_KEY_ITEM>"
  seal keygen --op-vault "<VAULT_OPS>" --op-title "<CI_PROD_AGE_KEY_ITEM>"
  ```
- [ ] **(Optional, recommended for macOS operators) Create a hardware-bound Secure Enclave key** using native tagged recipients (`age1tag1...`, **NOT** legacy `age1se1...`):
  ```sh
  mkdir -p ~/.config/sops/age && chmod 700 ~/.config/sops/age
  age-plugin-se keygen \
    --access-control=any-biometry-or-passcode \
    --recipient-type=tag \
    -o ~/.config/sops/age/se-identity.txt
  # Print the 67-char public recipient (age1tag1...)
  age-plugin-se recipients -i ~/.config/sops/age/se-identity.txt
  ```
  Always pair `age1tag1...` with `&recovery` in `.sops.yaml` — never make it the sole recipient.
- [ ] **(Track B / Track C) Create a read-only 1Password Service Account** scoped strictly to `<VAULT_OPS>` (read-only; zero access to `<VAULT_TIER0>`):
  - For **Track B**: store `OP_SERVICE_ACCOUNT_TOKEN` in protected GitHub Environments (e.g., `<PROJECT>-staging`, `<PROJECT>-prod` with Required Reviewers + `main`-only deployment branch policy). Never store it as a repository-wide secret accessible to PRs.
  - For **Track C** (optional controller host): place the token out-of-band at `/etc/sops/controller/op-service-account.token` (`0400 root:root`).
- [ ] **Provide only the public keys (`age1...`, `age1tag1...`) and non-secret `op://` references** back to the agent.

### Step 2 — Apply Track A (Repository Templates)

Copy the files from [`blueprint/repo/`](repo/) into the target repository root:

- [ ] [`repo/.sops.yaml`](repo/.sops.yaml) → `.sops.yaml`
  - Substitute `&recovery`, optional `&tier0_se`, `&ops`, `&ci_staging`, `&ci_prod` with the real public keys from Step 1.
  - If not using macOS Secure Enclave, remove `&tier0_se` / `*tier0_se` from `.sops.yaml`.
  - Keep the Tier-0 creation rule separate from Ops/CI rules and keep the catch-all rule human-only (fail-closed).
- [ ] [`repo/.seal.toml`](repo/.seal.toml) → `.seal.toml`
  - Keep top-level `parity = [...]` **above** all `[[keys]]` tables (TOML ordering requirement).
  - Substitute `<VAULT_TIER0>`, `<VAULT_OPS>`, and item names/IDs with canonical `op://` refs from `seal keygen`.
- [ ] [`repo/mise.toml`](repo/mise.toml) → `mise.toml` (or merge `[tools]` into an existing `mise.toml`).
- [ ] [`repo/scripts/verify-sops-recipients.py`](repo/scripts/verify-sops-recipients.py) → `scripts/verify-sops-recipients.py` (`chmod +x`).
- [ ] [`repo/scripts/test_verify_sops_recipients.py`](repo/scripts/test_verify_sops_recipients.py) → `scripts/test_verify_sops_recipients.py`.
- [ ] Initialize operator workstation preferences (non-secret `~/.config/seal/config.toml`):
  ```sh
  seal init --mode op
  ```
- [ ] Create or import initial bundles without exposing values in argv:
  ```sh
  seal import-op secrets/staging/app.sops.json API_TOKEN "op://<VAULT_OPS>/app-staging/api-token"
  seal import-op secrets/prod/app.sops.json API_TOKEN "op://<VAULT_OPS>/app-prod/api-token"
  ```

### Step 3 — Apply Track B (GitHub Actions CI)

Copy the workflows from [`blueprint/github-actions/`](github-actions/) into `.github/workflows/`:

- [ ] [`github-actions/sops-verify.yml`](github-actions/sops-verify.yml) → `.github/workflows/sops-verify.yml`
  - Runs on every PR and push to `main` with `contents: read` and **zero secrets**.
  - Runs `seal verify --json`, `scripts/verify-sops-recipients.py`, and `gitleaks`.
- [ ] [`github-actions/infra-apply.yml`](github-actions/infra-apply.yml) → `.github/workflows/infra-apply.yml`
  - Configure GitHub Environments (`<PROJECT>-staging`, `<PROJECT>-prod`) with **Deployment branches: `main` only** and **Required Reviewers** on production.
  - Set `OP_SERVICE_ACCOUNT_TOKEN` inside those protected Environments (never repo-wide).
  - Verify immutable plan SHA-256 parity between `plan` and `apply`.
  - Confirm `seal run <bundle> -- <tofu|ansible>` strips `OP_*`/`SOPS_*`/`AGE_*`/`SEAL_*` before executing the child process.

### Step 4 — Apply Track C (Hardened Linux Hosts, Tailscale SSH & Root Broker)

Only when managing self-hosted Linux servers, controllers, or AI agent workboxes:

- [ ] **Tailscale SSH ACLs:** Adapt [`tofu-tailscale/ops-ssh-acl.tf`](tofu-tailscale/ops-ssh-acl.tf) and [`tofu-tailscale/ops-ssh-acl.tftest.hcl`](tofu-tailscale/ops-ssh-acl.tftest.hcl).
  - Run `tofu test` to assert `group:admin -> ops`, `tag:controller -> ops@workbox`, zero `root` SSH anywhere, and zero `tag:controller -> ops@controller` or `workbox -> controller` paths.
- [ ] **4-stage zero-lockout `ops` admin cutover:** Follow [`ansible/ops-admin-cutover.md`](ansible/ops-admin-cutover.md) strictly in order. Do **not** drop `dev`'s `NOPASSWD:ALL` until both Tailscale SSH and break-glass port `2222` `ops` paths pass Stage 3 verification.
- [ ] **Command-allowlisted root secret broker:** Adapt [`ansible/sops-broker-policy.example.json`](ansible/sops-broker-policy.example.json) to render `/etc/sops-access/policy.json` (`0644 root:root` or `0640 root:<group>`), ensuring every profile has a non-empty `allowed_commands` list and hard denylist enforcement runs before any decryption.

---

## Safe Key Rotation & Retirement Protocol

When removing a retired, lost, or potentially exposed `age` key from `.sops.yaml`:

> **CRITICAL:** `sops updatekeys` / `seal rekey` re-wraps the existing Data
> Encryption Key (DEK) for the new recipient list — it does **NOT** rotate the
> DEK! A holder of the retired key who captured an older ciphertext or DEK
> could still decrypt values encrypted with the same DEK.
>
> Whenever you **retire** a key, you MUST rotate the DEK with `sops rotate -i`
> AND prove plaintext parity via SHA-256 without printing any plaintext!

Follow this exact procedure per bundle:

```sh
set -euo pipefail
bundle="secrets/prod/app.sops.json"

# 1. Update .sops.yaml to remove the retired key (keeping the new key set).
# 2. Hash canonical decrypted JSON BEFORE rotation (never print plaintext!).
before_sha="$(
  seal run --age-key-op-ref "op://<VAULT_TIER0>/<RECOVERY_AGE_KEY_ITEM>/private key" \
    -- sh -c 'sops decrypt --output-type json "$1" | jq -S -c . | sha256sum | awk "{print \$1}"' \
    _ "$bundle"
)"
# Or directly with SOPS_AGE_KEY loaded from op in a subshell that prints ONLY the hash:
before_sha="$(
  SOPS_AGE_KEY="$(op read --no-newline "op://<VAULT_TIER0>/<RECOVERY_AGE_KEY_ITEM>/private key")" \
    sops decrypt --output-type json "$bundle" | jq -S -c . | sha256sum | awk '{print $1}'
)"

# 3. Rotate the DEK AND re-encrypt to the current .sops.yaml recipients in place.
SOPS_AGE_KEY="$(op read --no-newline "op://<VAULT_TIER0>/<RECOVERY_AGE_KEY_ITEM>/private key")" \
  sops rotate -i "$bundle"

# 4. Hash canonical decrypted JSON AFTER rotation and assert exact SHA-256 parity.
after_sha="$(
  SOPS_AGE_KEY="$(op read --no-newline "op://<VAULT_TIER0>/<RECOVERY_AGE_KEY_ITEM>/private key")" \
    sops decrypt --output-type json "$bundle" | jq -S -c . | sha256sum | awk '{print $1}'
)"

test "$before_sha" = "$after_sha"
echo "DEK rotated with verified SHA-256 plaintext parity: $bundle"
```

After rotating all affected bundles:
1. Rotate the actual upstream secrets (API tokens, passwords, signing keys) if the retired key was ever exposed.
2. Run all verification gates below before pushing.

---

## Verification Gates Checklist

Run every gate below before opening a PR or declaring adoption complete:

- [ ] **Tool & config health:**
  ```sh
  seal check --json
  ```
- [ ] **Zero-decryption bundle, MAC, recipient & `.seal.toml` parity check:**
  ```sh
  seal verify --json
  ```
- [ ] **Standalone strict recipient & 100% encrypted-leaf validator:**
  ```sh
  python3 scripts/verify-sops-recipients.py \
    --repo . \
    --mandatory-recipient "age1<58-char-bech32-recovery-public-key>"
  ```
- [ ] **Validator unit tests:**
  ```sh
  python3 -m unittest discover -s scripts -p 'test_verify_sops_recipients.py' -v
  ```
- [ ] **Secret leak scan across commits:**
  ```sh
  gitleaks git --no-banner --redact --log-opts="origin/main..HEAD" .
  ```
- [ ] *(Track C only)* **Tailscale SSH ACL offline policy tests:**
  ```sh
  tofu -chdir=tofu/tailscale test
  ```
- [ ] *(Track C only)* **Host broker negative test (must deny secret dumping):**
  ```sh
  # Must fail closed with non-zero exit before decrypting:
  ! seal run <profile> -- env
  ! seal run <profile> -- printenv
  ! seal run <profile> -- sh -c 'env'
  ```

---

## Directory Map

```text
blueprint/
├── README.md                                      # This agent-executable adoption playbook
├── architecture.md                                # Threat model, key hierarchy, SE age1tag1, broker & SO_PEERCRED design
├── repo/
│   ├── .sops.yaml                                 # Anchored multi-tier SOPS creation rules
│   ├── .seal.toml                                 # Per-path 1Password key mapping + cross-env parity
│   ├── mise.toml                                  # Pinned seal, sops, age, 1password-cli, gitleaks
│   └── scripts/
│       ├── verify-sops-recipients.py              # Standalone SOPS recipient, MAC & 100%-leaf validator
│       └── test_verify_sops_recipients.py         # Unit test suite for verify-sops-recipients.py
├── github-actions/
│   ├── sops-verify.yml                            # Zero-secret PR gate (seal verify + recipient check + gitleaks)
│   └── infra-apply.yml                            # Protected-Environment apply with immutable plan SHA
├── tofu-tailscale/
│   ├── ops-ssh-acl.tf                             # Declarative Tailscale SSH ACL (ops vs root isolation)
│   └── ops-ssh-acl.tftest.hcl                     # Offline mock_provider tofu test assertions
└── ansible/
    ├── ops-admin-cutover.md                       # 4-stage zero-lockout dev -> ops admin separation runbook
    └── sops-broker-policy.example.json            # Per-profile command-allowlisted root broker policy schema
```
