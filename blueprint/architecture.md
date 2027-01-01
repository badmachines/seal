# Reference Security Architecture & Threat Model

This document explains the security design behind the `seal` blueprint: why
each control exists, what compromises it contains, and which failure modes it
prevents.

---

## High-Level Architecture

```mermaid
flowchart TB
    subgraph OOB["Out-of-Band Root of Trust"]
        V0["1Password <VAULT_TIER0>\n(Human-only, Touch ID)\n&recovery + optional &tier0"]
        SE["MacBook Secure Enclave\n(Optional, non-exportable)\nage1tag1..."]
        V1["1Password <VAULT_OPS>\n(Scoped read-only SA)\n&ops, &ci_staging, &ci_prod"]
    end

    subgraph GIT["Git Repository (Public-Safe IaC + Encrypted Bundles)"]
        SOPS_CFG[".sops.yaml + .seal.toml"]
        T0_B["secrets/tier0/*.sops.*"]
        OPS_B["secrets/ops/*.sops.*"]
        ENV_B["secrets/{staging,prod}/*.sops.*"]
    end

    subgraph CI["Track B: Reusable GitHub Actions"]
        PR["PR Gate (reusable-verify.yml)\nZero secrets: seal verify --strict\n+ gitleaks"]
        APPLY["Protected Env (reusable-infra-apply.yml)\nRequired Reviewers + main only\nOP_SERVICE_ACCOUNT_TOKEN\nseal run -> tofu"]
    end

    subgraph HOST["Track C: Hardened Linux Host / Agent Workbox"]
        OPS_U["ops user (admin)\nTailscale SSH + port 2222\n/etc/ssh/authorized_keys/ops"]
        DEV_U["dev user (unprivileged)\nZero NOPASSWD:ALL\nZero docker/wheel group"]
        BROKER["Built-in Root Secret Broker\n/usr/local/bin/seal broker\n/etc/seal/broker.toml (schema v1)\ninitgroups/setgid/setuid + no_new_privs"]
        MCP["Track C+ mcp-proxy (uid: mcp-proxy)\n127.0.0.1:<port>/mcp (Streamable HTTP)\nCaddy + mcp-grafana via seal broker run"]
    end

    V0 -. "Human decrypt\n(Tier-0 + Recovery)" .-> T0_B
    SE -. "Touch ID decrypt\n(Paired with &recovery)" .-> T0_B
    V1 -. "Scoped SA read-only\n(Never Tier-0)" .-> APPLY
    V1 -. "Scoped SA (0400 root:root)\nController RAM only" .-> BROKER
    SOPS_CFG --> PR
    ENV_B --> APPLY
    OPS_B --> BROKER
    DEV_U -->|"sudo -n seal broker\n(90-seal-broker)"| BROKER
    BROKER -->|"allowed_callers=root\ntarget_user=mcp-proxy"| MCP
    DEV_U -->|"Native Streamable HTTP\n(zero tokens in dev RAM)"| MCP
```

---

## Threat Model & Blast-Radius Containment

| Threat Scenario | Primary Controls | Blast Radius Outcome |
|---|---|---|
| **Prompt-injected AI agent or compromised `dev` shell on a workbox** | Zero `NOPASSWD:ALL`, zero `docker` group, zero on-disk `age` key readable by `dev`, command-allowlisted root broker with hard denylist (`env`, `printenv`, `sh -c`, `python -c`), `seal` zero-decryption inspection (`keys`, `diff`, `verify`) | Agent cannot dump raw secret values, cannot read Tier-0 bundles, cannot escalate to `ops` or `root`, and cannot pivot to the controller host. |
| **Malicious pull request in GitHub Actions** | `sops-verify.yml` runs with `contents: read` and zero secrets; `OP_SERVICE_ACCOUNT_TOKEN` lives exclusively in `main`-only protected GitHub Environments with Required Reviewers | PRs cannot access 1Password, cannot decrypt any bundle, and are blocked from merging if they add plaintext values, weaken recipients, or break `sops.mac`. |
| **Lost, stolen, or dead operator laptop** | Secure Enclave key (`age1tag1...`) is non-exportable and biometric-gated; every bundle ALSO includes `&recovery` in `<VAULT_TIER0>` | Thief cannot extract the hardware key; operator replaces laptop immediately using `&recovery`, removes old `age1tag1...`, and rotates DEKs with `sops rotate -i`. |
| **Compromised controller host or CI runner** | Zero static `age` private keys on disk or in GitHub repo secrets; `OP_SERVICE_ACCOUNT_TOKEN` has read-only access ONLY to `<VAULT_OPS>` (never `<VAULT_TIER0>`); instant central revocation + audit log in 1Password | Tier-0 control-plane credentials remain cryptographically unreadable. Revoking one Service Account token cuts off operational decryption immediately. |
| **Accidental secret leakage into child subprocesses, logs, or LLM context** | `seal` passes secret values only via stdin / hidden TTY / `op` pipes, zeroizes buffers in RAM, scrubs `OP_*`/`SOPS_*`/`AGE_*`/`SEAL_*`/`INFISICAL_*` and loader/interpreter env vars (`LD_*`, `DYLD_*`, `NODE_OPTIONS`, `PYTHONPATH`, etc.) before exec | Secrets never appear in `argv`, shell history, LLM transcripts, or `OP_SERVICE_ACCOUNT_TOKEN` inherited by OpenTofu/Ansible children. |

---

## 1. Two-Tier 1Password Key Hierarchy

Separating human-only Tier-0 credentials from automated operational
credentials prevents an automated pipeline or controller compromise from
escalating into full cloud/account takeover:

1. **Tier-0 Vault (`<VAULT_TIER0>`) — Human-Only Interactive / Touch ID:**
   - Accessible **only** to human administrators through interactive 1Password
     authentication (Touch ID / biometric / passkey).
   - **Zero Service Accounts** are ever granted access to `<VAULT_TIER0>`.
   - Holds `&recovery` (the mandatory master recovery X25519 key included as a
     recipient on **every** SOPS bundle in the organization) and any human-only
     Tier-0 keys.
   - Protects `secrets/tier0/**` (cloud root/org IAM, DNS registrar/zone admin,
     Tailscale control-plane admin, backup recovery keys, personal/root host
     credentials).

2. **Ops Vault (`<VAULT_OPS>`) — Scoped Read-Only Automation:**
   - Holds `&ops`, `&ci_staging`, and `&ci_prod` `age` keys.
   - Accessed headlessly via one or more **read-only 1Password Service
     Accounts** scoped exclusively to `<VAULT_OPS>` (or per-environment
     sub-vaults for strict staging/prod isolation).
   - Provides **instant central revocation** and **1Password audit logs** for
     every CI apply or controller decryption without storing long-lived `age`
     private keys on Linux disks or in GitHub Actions secrets.
   - Even if a Service Account token is leaked, `<VAULT_TIER0>` bundles remain
     cryptographically unopenable because `&ops`/`&ci_*` are not recipients on
     `secrets/tier0/**`.

---

## 2. Hardware-Bound MacBook Secure Enclave (`age1tag1...`)

Operators on macOS can add hardware-backed decryption using
`age-plugin-se` with **native tagged P-256 recipients** (`age1tag1...`):

```sh
age-plugin-se keygen \
  --access-control=any-biometry-or-passcode \
  --recipient-type=tag \
  -o ~/.config/sops/age/se-identity.txt
```

### Why `age1tag1...` (67 chars) Instead of Legacy `age1se1...` (66 chars)

| Property | Native Tagged `age1tag1...` (`--recipient-type=tag`) | Legacy Plugin `age1se1...` (default in older guides) |
|---|---|---|
| **Recipient format** | 67-char Bech32 (`age1tag1` + 59 chars, 33-byte compressed SEC-1 P-256 point) | 66-char Bech32 (`age1se1` + 59 chars, custom plugin HRP) |
| **Linux `sops` encrypt / `seal set` / `seal rekey`** | **Works natively on Linux with zero plugins installed** (standard `filippo.io/age` tagged P-256 support in modern `sops` / `age`) | **Breaks on Linux!** `sops` tries to spawn `age-plugin-se` during encryption/rekeying, which only exists on macOS |
| **macOS decryption** | Invokes `age-plugin-se` + Touch ID locally on the operator's Mac | Invokes `age-plugin-se` + Touch ID locally on the operator's Mac |
| **`seal verify --strict` validation** | Cryptographically validated (33-byte compressed P-256 point) | Accepted for migration compatibility; prefer migrating to `age1tag1...` |

### Mandatory Recovery Pairing Rule

Secure Enclave private keys are **non-exportable by design** — they cannot be
backed up or migrated to a replacement Mac. Therefore:

- **NEVER** encrypt any bundle solely to an `age1tag1...` recipient.
- **ALWAYS** pair `age1tag1...` with the 1Password `&recovery` X25519 key in
  `.sops.yaml` (enforced by `--require-recipient` in `seal verify --strict`).
- When replacing a laptop: decrypt/rotate using `&recovery` from
  `<VAULT_TIER0>`, replace the old `age1tag1...` anchor in `.sops.yaml`, and
  run `sops rotate -i` (with SHA-256 plaintext parity verification) so the
  retired laptop's hardware key can no longer unwrap new DEKs.

---

## 3. Zero Static `age` Private Keys & Environment Scrubbing

### No Static `age` Keys on Linux Controller Disks or GitHub Secrets

- **GitHub Actions:** Never put `AGE-SECRET-KEY-1...` in GitHub Actions
  secrets. Prefer **OIDC Workload Identity Federation** (`id-token: write`) for
  cloud/tailnet/registry authentication first. Where SOPS bundle decryption is
  required in CI (e.g., `reusable-infra-apply.yml`), use either:
  - **1Password Credential Broker (Workload Identity OIDC):** binds a 1Password
    Environment (containing only `SOPS_AGE_KEY`) to the exact GitHub repo,
    branch, and Environment via OIDC plus `OP_INTEGRATION_KEY` (no `op` CLI
    needed in CI; `SEAL_AGE_KEY_FILE` is removed on step exit), OR
  - **Service Account mode:** a scoped read-only `OP_SERVICE_ACCOUNT_TOKEN`
    inside a branch-protected, reviewer-gated GitHub **Environment**, letting
    `seal` fetch the `age` key into zeroized memory on demand.
- **Linux Controller Hosts:** Replace any on-disk controller `age` key with a
  root-only `0400 root:root` `OP_SERVICE_ACCOUNT_TOKEN` file consumed solely by
  the root broker, which fetches the `<VAULT_OPS>` `age` key into root RAM via
  pinned `op` and passes it only to pinned `sops`.
- **Workboxes / Passive Servers (Optional Local Host Key):** Where a server
  must decrypt its own local runtime profiles without external SaaS runtime
  dependency, store a per-host `age` key strictly at `0400 root:root`
  (`/etc/sops/host/age.key`), scoped ONLY to that single host's least-privilege
  runtime profiles — never to Tier-0 or cross-host bundles.

### Mandatory Environment Scrubbing & Zero Secrets in `argv` / Remote Command Lines

- **Never pass secrets in CLI positional arguments, `ssh`, or `docker exec`
  command lines:** Deliver secrets strictly via child process environment
  variables (injected by `seal run` or the root broker) or `stdin` pipes —
  never in `argv` or shell command strings. Passing a secret in a command line
  leaks credentials through multiple independent channels:
  - **Shell glob/parse failure echo:** Passing a Postgres URL containing
    `?sslmode=verify-full` as an `ssh` argument causes remote `zsh` glob
    expansion (`?` wildcard) to fail and echo the **full URL and password**
    directly into `stdout`/`stderr`, CI logs, and AI agent transcripts.
  - **Process table & audit exposure:** Positional arguments are visible to
    other local users via `ps` / `/proc/<pid>/cmdline`, shell history, and
    `sudo`/audit logs.
  - **Broker enforcement:** Keep `ssh`, `sh -c`, and `bash -c` on the root
    secret broker's hard denylist so callers cannot re-export injected
    environment variables into remote shell command lines.

Both `seal run` and the host root broker scrub the child environment before
executing any command:

- **Stripped prefixes:** `OP_*` (`OP_SERVICE_ACCOUNT_TOKEN`,
  `OP_CONNECT_TOKEN`, `OP_SESSION_*`), `SOPS_*`, `AGE_*`, `SEAL_*`,
  `INFISICAL_*`, `BASH_FUNC_*`, `LD_*`, `DYLD_*`, `XDG_*`, `LC_*`.
- **Forbidden/rejected injected variable names:** `PATH`, `HOME`, `SHELL`,
  `USER`, `LOGNAME`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `NODE_OPTIONS`,
  `PYTHONPATH`, `RUBYLIB`, `RUBYOPT`, `BASH_ENV`, `ENV`, `IFS`, `GCONV_PATH`.
- **Least-privilege filtering:** Local `seal run --only KEY1,KEY2` injects only
  the exact keys the target command requires, and cross-bundle/cross-profile
  key collisions fail closed.

---

## 4. Hardened Linux Host Model (Track C)

On shared development workboxes, build hosts, and controller servers running AI
coding agents:

### Dedicated `ops` Admin User vs Unprivileged `dev` User

- **`dev` (developers & AI coding agents):**
  - **Zero `NOPASSWD:ALL` sudo.**
  - **Zero privileged group memberships** (`sudo`, `wheel`, `adm`, `lxd`,
    `incus-admin`, `docker`).
  - Allowed only exact, wildcard-free `sudo -n` entry points (such as the root
    secret broker) or unprivileged `AF_UNIX` `SO_PEERCRED` sockets.
- **`ops` (host administration & Ansible convergence):**
  - Dedicated administrative account reachable only by `group:admin` (human
    operators) and `tag:controller` (for managed workboxes only — never
    controller-to-controller or workbox-to-controller).
  - Never granted SSH as `root` anywhere in the Tailscale ACL.

### Privilege-Separated Break-Glass OpenSSH (Port `2222`)

Keep a secondary private OpenSSH daemon (or match block) on TCP port `2222`
reachable only by `group:admin` and `tag:controller` as break-glass recovery if
Tailscale SSH is degraded:

- Store authorized keys in root-owned `/etc/ssh/authorized_keys/%u`
  (`0755 root:root` directory, `0644 root:root` files), configured via
  `AuthorizedKeysFile /etc/ssh/authorized_keys/%u`.
- Keep keys **outside** `/home/<user>/.ssh` so no unprivileged user or agent
  can modify or plant administrative SSH keys.
- Disable `PermitRootLogin`, `PasswordAuthentication`, and agent forwarding.

### The `docker` Group Root-Equivalence Caveat

> **WARNING:** Adding `dev` to the `docker` group (or `lxd`/`incus-admin`) is
> **functionally identical to granting `NOPASSWD:ALL` root**. Any member of
> `docker` can bind-mount `/` into a container and read `/etc/sops/**`,
> `/etc/shadow`, or overwrite `/etc/sudoers.d/`.
>
> Never treat `ops`/`dev` separation as complete while `dev` remains in
> `docker`. Use rootless containers, isolated remote builders, or a
> `SO_PEERCRED`-authenticated control daemon instead.

### Zero-Lockout 4-Stage Cutover

Never drop `dev`'s administrative privileges in the same step that introduces
`ops`. Follow the 4-stage cutover in
[`ansible/ops-admin-cutover.md`](ansible/ops-admin-cutover.md):

1. Provision `ops` + root-owned `/etc/ssh/authorized_keys/ops` (additive).
2. Apply additive Tailscale SSH ACL + port `2222` grant.
3. Pass the **mandatory dual-path verification gate** (both Tailscale SSH and
   port `2222` reach `ops` and succeed with `sudo -n id`, and Ansible `--check`
   converges cleanly as `ops`).
4. Remove `dev`'s `NOPASSWD:ALL` and privileged groups, install exact broker
   `sudoers.d` rule, and verify negative tests.

---

## 5. Built-In `seal broker`, Write Delegation & Track C+ `mcp-proxy`

Instead of maintaining bespoke Ruby or shell broker scripts on every Linux
host, `seal` ships a portable, static Rust root broker (`seal broker`) and a
single-command host bootstrap (`sudo seal init --mode broker --user dev`).

### One-Command Host Bootstrap (`sudo seal init --mode broker`)

Running `sudo /usr/local/bin/seal init --mode broker --user dev`:

1. Verifies `/usr/local/bin/seal` is a regular, non-symlink, root-owned,
   non-group/world-writable executable with safe root-owned ancestor
   directories.
2. Creates `/etc/seal` (`0755 root:root`), `/etc/seal/profiles`
   (`0750 root:root`), and `/etc/seal/broker.toml` (`0644 root:root`,
   `schema_version = 1`, fail-closed by default).
3. Stages `/etc/sudoers.d/90-seal-broker` (`0440 root:root`), validates it with
   `visudo -cf` **before** modifying `/etc/seal/broker.toml` or
   `/etc/sudoers.d/`, and commits both atomically.

When `/etc/seal/broker.toml` is present on a host, unprivileged
`seal run <profile> [--only K1,K2] -- <cmd...>` automatically delegates to
`sudo -n /usr/local/bin/seal broker run ...`, and `seal broker` hard-locks
`--config` to `/etc/seal/broker.toml` whenever `SUDO_USER`/`SUDO_UID` is set
(refusing setuid execution altogether).

### Fail-Closed `seal broker` Execution Flow

1. **Validate caller, tenant & target user:** Resolve `SUDO_UID` / `SUDO_USER`
   (refusing mismatches), verify caller is in `allowed_callers`, reject
   cross-company profile mixing, verify multi-profile invocations agree on
   `target_user` (never `root`), and enforce `PR_SET_DUMPABLE=0`.
2. **Validate command BEFORE any key fetch or decryption:**
   - Resolve executable path via a trusted `PATH` (never caller-controlled
     `PATH` or relative `./` outside approved repo roots).
   - Verify `realpath` containment, regular non-symlink file, safe ownership
     (`root` or target user), non-group/world-writable mode, and **hard
     refusal** of temporary directories (`/tmp`, `/var/tmp`, `/dev/shm`).
   - **Bounded wrapper peeling:** Peel at most `max_env_peel_depth` (default
     `2`, max `8`) leading `/usr/bin/env VAR=val` wrappers, permitting only
     explicitly allowlisted non-secret variables (`TF_IN_AUTOMATION`,
     `NO_COLOR`, `CI`, `TF_VAR_*`).
   - **Strongly-typed per-profile allowlist (`/etc/seal/broker.toml`):** Every
     profile declares a non-empty `allowed_commands` list (`exact_binary`,
     `repo_script`, `mise_exec`, or `uv_run`). Multi-profile calls require the
     **strict intersection** of all requested profiles' command policies.
   - **Defense-in-depth hard denylist:** Reject secret-dumping and arbitrary
     evaluation primitives (`printenv`, shells, `cat`, `jq`, `awk`, `sed`,
     `grep`, `rg`, `base64`, `xxd`, `curl`, `wget`, `nc`, `ssh`, `perl`, `php`,
     `lua`, bare `node`, and eval flags `-c`, `-e`, `-E`, `-r`, `-m`, `-i`,
     `-s`, `-p`, `--eval`, `--print`, `--command`, `--interactive`, `-`).
   - **Pre-decryption `--only` / `allowed_keys` check:** Fail closed before
     calling `sops` or `op` if requested keys are dangerous or excluded by
     `allowed_keys`.
3. **Decrypt in root RAM, drop privileges, `execve`:**
   - Decrypt bundles in zeroized root memory with `umask 077`, never touching
     disk or `argv`.
   - Drop privileges permanently via `initgroups` → `setgid` → `setuid`,
     enforce Linux `PR_SET_DUMPABLE=0` and `PR_SET_NO_NEW_PRIVS=1`
     (`no_new_privs = true`), scrub all `SOPS_*`/`AGE_*`/`OP_*`/`SEAL_*`/
     loader/interpreter env vars, and `execve` the canonicalized binary.

### Seamless Controller Write Delegation (`[bundles] allow_write = true`)

On dedicated controller hosts (never workboxes), opting in to
`[bundles] enabled = true` and `allow_write = true` with narrow `allowed_roots`
allows unprivileged `dev` to run normal `seal set`, `seal unset`, and
`seal deliver` commands without holding any `age` key or 1Password token:

- When unprivileged `seal` detects `allow_write = true` in
  `/etc/seal/broker.toml` (and no explicit `--age-key-*` or ambient
  `SOPS_AGE_KEY*` override is active), it transparently delegates to
  `sudo -n /usr/local/bin/seal broker set|unset|deliver`, streaming secret
  values exclusively over `stdin` into zeroized RAM.
- The broker verifies path containment under `allowed_roots` (rejecting
  symlinks, temp paths, and `denied_path_patterns`), encrypts in root memory,
  and commits via component-wise `openat(..., O_NOFOLLOW)`, CSPRNG temp files,
  `fchown`/`fchmod`, and `renameat`.
- **Cryptographic Tier-0 boundary:** Because SOPS MAC does not bind file paths,
  always encrypt Tier-0 bundles to a separate `age` key not configured under
  `[bundles]`; `denied_path_patterns` is defense-in-depth only.

### Track C+ Local Credential-Injecting MCP Proxy ("Bifrost for MCPs")

Traditional remote MCP setups (`mcp-remote` or static bearer tokens in
`~/.claude.json` / `~/.codex/config.toml`) expose long-lived SaaS tokens in
`dev`-readable config files, process `argv`, or agent-accessible RAM.

Track C+ eliminates `mcp-remote` and isolates MCP credentials behind a local
loopback Streamable HTTP proxy (`http://127.0.0.1:<port>/mcp`) launched
directly by systemd via `seal broker run` — with **zero custom launcher
scripts**:

1. **Dedicated unprivileged service user (`mcp-proxy`):** Separate UID/GID from
   `dev`, so `dev` cannot `ptrace`, read `/proc/<pid>/environ`, or access
   service state.
2. **Root-only broker profiles:** Service profiles in `/etc/seal/broker.toml`
   set `allowed_callers = ["root"]`, `target_user = "mcp-proxy"`, strict
   `allowed_keys`, and exact binary/argument rules (`caddy` or `mcp-grafana`).
   Unprivileged `dev` can never invoke these profiles through `sudo`.
3. **Hardened systemd units (`mcp-proxy-caddy.service`, `mcp-grafana@.service`):**
   - Run `ExecStart=/usr/local/bin/seal broker run --only <KEYS> <PROFILE> -- <BIN ...>`
     under `CapabilityBoundingSet=CAP_SETUID CAP_SETGID`, `NoNewPrivileges=yes`,
     `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, and `LimitCORE=0`.
   - `seal broker run` decrypts only the allowlisted key(s) in zeroized root
     RAM, drops to `mcp-proxy`, and `execve`s the server directly.
4. **Loopback reverse-proxy guards (`Caddyfile.example`):**
   - Disables Caddy admin API (`admin off`), `auto_https off`, and
     `persist_config off`.
   - Rejects unexpected `Host` headers and any browser `Origin` header with
     HTTP `403` (preventing DNS-rebinding and cross-origin exfiltration).
   - Forwards only exact `handle /mcp` with `flush_interval -1` (SSE /
     Streamable HTTP), `header_up Host {upstream_hostport}`, and
     `header_up Authorization {$EXAMPLE_MCP_AUTHORIZATION}` (404 on all other
     paths, plus unauthenticated `/healthz`).
5. **Native client configuration:** Claude Code, Codex, and Antigravity connect
   to native Streamable HTTP `http://127.0.0.1:<port>/mcp` with zero secrets in
   client configs, env, argv, or agent context.

### `SO_PEERCRED` Unix-Socket Delivery Pattern (Multi-Bundle Daemons)

For multi-bundle OpenTofu wrappers, remote build dispatchers, or host services
where `sudo` rules become awkward or multi-tenant isolation is needed without
`sudo`:

1. Run a privileged root-owned daemon listening on a Unix domain socket
   (`/run/<service>/broker.sock`, mode `0660 root:<caller-group>`, created
   under `umask(0o117)` or systemd socket activation).
2. On every connection, BEFORE reading or parsing any request bytes, call
   `getsockopt(SOL_SOCKET, SO_PEERCRED)` to read kernel-verified
   `(pid, uid, gid)`.
3. Map kernel `(uid, gid)` through a strict principal authorizer table:
   - Pin each tenant/user UID to only its permitted bundles/operations (never
     trust a client-supplied username or `--sudo-user` flag).
   - Reject `root` or unmapped UIDs unless explicitly authorized.
4. Return only scoped execution results (or pass a one-shot memfd/pipe with
   validated policy enforcement) over the socket — eliminating `sudo` rules,
   eliminating group-based root equivalence, and guaranteeing kernel-enforced
   caller identity on every request.
