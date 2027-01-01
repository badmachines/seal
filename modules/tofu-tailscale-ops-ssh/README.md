# `tofu-tailscale-ops-ssh` OpenTofu Module

Declarative Tailscale SSH and break-glass OpenSSH ACL policy enforcing `ops` vs
`dev` host privilege separation with zero `root` SSH anywhere.

## Security Invariants

- **`admin_group` → managed tags:** SSH as `ops_user` or `dev_user`, never `root`.
- **Optional `controller_tag` → `workbox_tags`:** SSH strictly as `ops_user`, never `dev_user`, never `root`, and never `controller_tag → controller_tag`.
- **Zero lateral workbox SSH:** No workbox tag may SSH to `controller_tag` or to any workbox tag.
- **CI-only organizations:** Omit `controller_tag` (defaults to `null`) when you do not run a persistent controller host.

## Usage — Standalone (`manage_acl = true`)

Manage the entire `tailscale_acl` resource directly:

```hcl
module "ops_ssh" {
  source = "git::https://github.com/badmachines/seal.git//modules/tofu-tailscale-ops-ssh?ref=v0.8.2"

  admin_members  = ["admin@example.com"]
  controller_tag = "tag:controller" # omit for CI-only orgs
  workbox_tags   = ["tag:workbox", "tag:builder"]
  manage_acl     = true
}
```

## Usage — Composition (`manage_acl = false`, default)

Merge module outputs into an existing `tailscale_acl` resource:

```hcl
module "ops_ssh" {
  source = "git::https://github.com/badmachines/seal.git//modules/tofu-tailscale-ops-ssh?ref=v0.8.2"

  admin_members = ["admin@example.com"]
  workbox_tags  = ["tag:workbox"]
}

resource "tailscale_acl" "main" {
  acl = jsonencode({
    groups    = merge(local.existing_groups, module.ops_ssh.groups)
    tagOwners = merge(local.existing_tag_owners, module.ops_ssh.tag_owners)
    grants    = concat(local.existing_grants, module.ops_ssh.acl_rules)
    ssh       = concat(local.existing_ssh, module.ops_ssh.ssh_rules)
    sshTests  = concat(local.existing_ssh_tests, module.ops_ssh.ssh_tests)
  })
}
```

## Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `admin_members` | `list(string)` | *(required)* | Tailscale user logins in `admin_group` |
| `admin_group` | `string` | `"group:admin"` | Tailscale admin group name |
| `controller_tag` | `string` | `null` | Optional persistent controller tag (`null` for CI-only orgs) |
| `workbox_tags` | `list(string)` | `["tag:workbox"]` | Managed workbox/server tags |
| `ops_user` | `string` | `"ops"` | Dedicated non-root admin Unix user (POSIX username; no `root`/`autogroup:*`) |
| `dev_user` | `string` | `"dev"` | Optional unprivileged interactive/agent Unix user (`null` for ops-only hosts) |
| `break_glass_ssh_port` | `number` | `2222` | Break-glass OpenSSH TCP port |
| `manage_acl` | `bool` | `false` | Create `tailscale_acl.this` directly when `true` |

## Outputs

| Name | Description |
|---|---|
| `ssh_rules` | Tailscale SSH rules (`ops`/`dev`, zero `root`) |
| `acl_rules` | Tailscale grants for TCP `22` and `break_glass_ssh_port` |
| `ssh_tests` | Declarative Tailscale `sshTests` assertions |
| `groups` | `admin_group` → `admin_members` map |
| `tag_owners` | `tagOwners` map for managed tags |
| `policy` | Complete policy object (`groups`, `tagOwners`, `grants`, `ssh`, `sshTests`, `tests`) |
| `policy_json` | JSON-encoded `policy` string for `tailscale_acl.acl` |

## Offline Unit Tests

```sh
tofu -chdir=modules/tofu-tailscale-ops-ssh init -backend=false
tofu -chdir=modules/tofu-tailscale-ops-ssh validate
tofu -chdir=modules/tofu-tailscale-ops-ssh test
```
