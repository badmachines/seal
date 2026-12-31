# Zero-Lockout 4-Stage `ops` Admin Cutover Runbook (Track C)

This runbook separates host administration (**`ops`**) from interactive
development and AI coding agents (**`dev`**) on Linux servers and workboxes
with **zero risk of administrative lockout**.

> **Golden Rule:** Never drop `dev`'s `NOPASSWD:ALL` or privileged groups in
> the same step that introduces `ops`. Every host MUST pass the **Stage 3
> Dual-Path Verification Gate** before executing Stage 4.

---

## Pre-Flight Checklist

Before touching a host:

- [ ] Confirm out-of-band console / IPMI / cloud serial console access exists
      as last-resort recovery.
- [ ] Audit `dev`'s current group memberships (`id dev`) and sudo rules
      (`sudo -l -U dev`).
- [ ] **Check the `docker` group root-equivalence caveat:** Any user in
      `docker`, `lxd`, `incus-admin`, `wheel`, `sudo`, or `adm` can trivially
      escalate to `root` (for example, bind-mounting `/` into a container to
      read `/etc/sops/**`). Plan how `dev` runs builds without raw `docker`
      socket access (rootless containers, remote build pool, or a
      `SO_PEERCRED`-authenticated control daemon) before declaring cutover
      complete.
- [ ] Generate a dedicated break-glass SSH keypair for `ops` (stored in
      `<VAULT_TIER0>` or hardware key) — distinct from `dev`'s SSH keys.

---

## Stage 1 — Provision `ops` & Privilege-Separated Authorized Keys (Additive)

This stage is strictly additive; `dev` retains its existing access throughout.

1. Create the dedicated `ops` account with locked password (`passwd -l ops`):
   ```sh
   sudo useradd --create-home --shell /bin/bash ops
   sudo passwd -l ops
   ```
2. Install **privilege-separated authorized keys** outside `/home/ops/.ssh` so
   no unprivileged user or agent can tamper with administrative keys:
   ```sh
   sudo install -d -o root -g root -m 0755 /etc/ssh/authorized_keys
   # Write ONLY the ops break-glass public key(s) into /etc/ssh/authorized_keys/ops
   sudo install -o root -g root -m 0644 /tmp/ops.pub /etc/ssh/authorized_keys/ops
   sudo rm -f /tmp/ops.pub
   ```
3. Configure private break-glass OpenSSH on TCP port `2222` (bound to the
   Tailscale or management interface) in `/etc/ssh/sshd_config.d/90-break-glass-ops.conf`:
   ```text
   Port 2222
   PermitRootLogin no
   PasswordAuthentication no
   KbdInteractiveAuthentication no
   AllowAgentForwarding no
   AllowUsers ops
   AuthorizedKeysFile /etc/ssh/authorized_keys/%u
   ```
   Validate with `sudo sshd -t` and reload `sshd` (confirm the host firewall
   allows TCP `2222` only on the private Tailscale/management interface).
4. Grant `ops` administrative sudo via a dedicated file
   `/etc/sudoers.d/10-ops-admin` (`0440 root:root`, validated with `visudo -cf`):
   ```text
   ops ALL=(ALL:ALL) NOPASSWD: ALL
   ```
   *(Or require password/FIDO2/PAM verification according to your organization's
   policy for interactive hosts.)*

---

## Stage 2 — Extend Tailscale SSH ACL & Break-Glass Grants (Additive)

1. Apply [`../tofu-tailscale/main.tf`](../tofu-tailscale/main.tf) (which sources
   the versioned [`modules/tofu-tailscale-ops-ssh`](../../modules/tofu-tailscale-ops-ssh/README.md)
   module, pre-verified by its offline `tofu test` suite).
2. Verify the active ACL grants:
   - `group:admin` → `ops` (and `dev`) on `tag:controller` and managed workboxes
     (never `root`).
   - `tag:controller` → `ops` on managed workboxes (never `root`, never
     `tag:controller` → `tag:controller`).
   - TCP `2222` break-glass reachability for `group:admin` and
     `tag:controller` only.

---

## Stage 3 — Mandatory Dual-Path Verification Gate

**STOP HERE** until **every single check below passes** on the target host:

- [ ] **Path 1 — Tailscale SSH as `ops` (from admin workstation):**
      ```sh
      ssh -o BatchMode=yes ops@<host> 'sudo -n id'
      # Expected: uid=0(root) gid=0(root) groups=0(root)
      ```
- [ ] **Path 2 — Break-glass OpenSSH port `2222` as `ops` (independent of Tailscale SSH):**
      ```sh
      ssh -o BatchMode=yes -p 2222 -i <ops-break-glass-key> ops@<host-tailscale-ip> 'sudo -n id'
      # Expected: uid=0(root) gid=0(root) groups=0(root)
      ```
- [ ] **Controller path (if using a controller host):**
      ```sh
      # From tag:controller to managed workbox:
      ssh -o BatchMode=yes ops@<workbox> 'sudo -n id'
      ```
- [ ] **Ansible convergence check using `ansible_user=ops`:**
      ```sh
      ansible-playbook -i inventory/hosts.yml --limit <host> -e ansible_user=ops --check --diff playbooks/site.yml
      ```
- [ ] **Root secret broker bootstrap & smoke check:**
      Bootstrap `/etc/seal/broker.toml` and `/etc/sudoers.d/90-seal-broker`
      with a single command (validates `/usr/local/bin/seal` ownership and runs
      `visudo -cf` before committing):
      ```sh
      sudo /usr/local/bin/seal init --mode broker --user dev --host-key-file /etc/seal/age.key
      sudo /usr/local/bin/seal broker check --json
      ```
      Verify `/usr/local/bin/seal` (`0755 root:root`), `/etc/seal/broker.toml`
      (`0644 root:root`), and `/etc/sudoers.d/90-seal-broker` (`0440 root:root`)
      are ready before removing `dev`'s broad sudo rule.

If **any** Stage 3 check fails, fix it while `dev` still has access. Do NOT
proceed to Stage 4 until all five checks are green.

---

## Stage 4 — Drop `dev` `NOPASSWD:ALL` & Privileged Groups

Execute Stage 4 **connected as `ops`**:

1. Confirm the managed sudoers drop-in created by `sudo seal init --mode broker --user dev`
   is in place at `/etc/sudoers.d/90-seal-broker` (`0440 root:root`, validated
   with `visudo -cf`):
   ```text
   Defaults!/usr/local/bin/seal env_reset, secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
   dev ALL=(root) NOPASSWD: /usr/local/bin/seal broker list, /usr/local/bin/seal broker list --json, /usr/local/bin/seal broker check, /usr/local/bin/seal broker check --json, /usr/local/bin/seal broker run *, /usr/local/bin/seal broker exec *, /usr/local/bin/seal broker set *, /usr/local/bin/seal broker unset *, /usr/local/bin/seal broker deliver, /usr/local/bin/seal broker deliver --json
   ```
   *(`seal broker` hard-locks `--config` to `/etc/seal/broker.toml` whenever
   invoked under `sudo`, and enforces per-profile `allowed_commands` + hard
   denylists strictly before any decryption.)*
2. Remove `dev`'s `NOPASSWD:ALL` sudoers file(s) (e.g., `/etc/sudoers.d/90-dev`
   or cloud-init sudoers entries) and validate `sudo visudo -c`.
3. Remove `dev` from all root-equivalent and privileged groups:
   ```sh
   for grp in sudo wheel adm docker lxd incus-admin; do
     if getent group "$grp" >/dev/null && id -nG dev | tr ' ' '\n' | grep -qx "$grp"; then
       sudo gpasswd -d dev "$grp"
     fi
   done
   ```
4. **Post-cutover verification (positive + negative tests):**
   - [ ] `dev` cannot run arbitrary sudo:
         ```sh
         ssh dev@<host> 'sudo -n id'
         # Expected: non-zero exit ("a password is required" / "not allowed")
         ```
   - [ ] `dev` has zero privileged groups:
         ```sh
         ssh dev@<host> 'id'
         # Expected: NO sudo, wheel, adm, docker, lxd, incus-admin
         ```
   - [ ] `dev` cannot read host SOPS keys or break-glass `ops` keys:
         ```sh
         ssh dev@<host> 'test ! -r /etc/seal/age.key && test ! -w /etc/ssh/authorized_keys/ops'
         ```
   - [ ] `dev` CAN inspect broker profiles and run allowlisted commands via `seal run <profile> -- <allowed-cmd>`:
         ```sh
         ssh dev@<host> 'seal check --json && sudo -n /usr/local/bin/seal broker list --json'
         ```
   - [ ] `dev` CANNOT dump secrets through the broker:
         ```sh
         ssh dev@<host> '! seal run <profile> -- env'
         ssh dev@<host> '! seal run <profile> -- printenv'
         ssh dev@<host> '! seal run <profile> -- sh -c env'
         ```
   - [ ] `ops` still passes both Tailscale SSH and port `2222` checks.

---

## Rollback Procedure

If a legitimate automation workflow breaks immediately after Stage 4:

1. Connect via **either** verified `ops` path (Tailscale SSH or port `2222`).
2. Inspect the broker denial reason in `stderr` or syslog/journald — in almost
   all cases the right fix is adding a narrow `allowed_commands` entry in
   `/etc/seal/broker.toml` (committed via Git + Ansible and verified with
   `sudo /usr/local/bin/seal broker check --json`), NOT restoring
   `NOPASSWD:ALL`.
3. Only for true emergency host recovery, temporarily restore a time-boxed
   `sudoers.d` rule via `ops`, capture the root cause, and re-run Stage 4.
