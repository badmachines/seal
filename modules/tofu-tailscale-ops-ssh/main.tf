# Declarative Tailscale SSH & break-glass ACL policy for ops/dev privilege separation.
#
# Security invariants enforced declaratively and verified by `tests/ops_ssh_acl.tftest.hcl`:
#   1. `admin_group` may SSH as `ops_user` or `dev_user` to all managed tags — NEVER `root`.
#   2. When `controller_tag` is set, `controller_tag` may SSH strictly as `ops_user` to
#      `workbox_tags` ONLY — NEVER as `root`, NEVER as `dev_user`, and NEVER to itself.
#   3. No workbox tag may SSH to `controller_tag` or to another workbox tag.
#   4. Break-glass OpenSSH TCP port (`break_glass_ssh_port`) is reachable ONLY from
#      `admin_group` (to all managed tags) and optional `controller_tag` (to `workbox_tags`).

locals {
  has_controller   = var.controller_tag != null
  all_managed_tags = local.has_controller ? concat([var.controller_tag], var.workbox_tags) : var.workbox_tags

  groups = {
    (var.admin_group) = var.admin_members
  }

  tag_owners = {
    for tag in distinct(local.all_managed_tags) : tag => [var.admin_group]
  }

  ssh_rules = concat(
    [
      # Human administrators reach controller (if present) and all workboxes as ops or dev (never root).
      {
        action = "accept"
        src    = [var.admin_group]
        dst    = local.all_managed_tags
        users  = [var.ops_user, var.dev_user]
      },
    ],
    local.has_controller ? [
      # Controller reaches managed workboxes strictly as ops (never root, never itself).
      {
        action = "accept"
        src    = [var.controller_tag]
        dst    = var.workbox_tags
        users  = [var.ops_user]
      },
    ] : [],
  )

  acl_rules = concat(
    [
      # Tailscale SSH (TCP 22) + break-glass OpenSSH for human admins.
      {
        src = [var.admin_group]
        dst = local.all_managed_tags
        ip  = ["tcp:22", "tcp:${var.break_glass_ssh_port}"]
      },
    ],
    local.has_controller ? [
      # Controller reaches managed workboxes on TCP 22 and break-glass port only.
      {
        src = [var.controller_tag]
        dst = var.workbox_tags
        ip  = ["tcp:22", "tcp:${var.break_glass_ssh_port}"]
      },
    ] : [],
  )

  controller_tags         = local.has_controller ? [var.controller_tag] : []
  controller_workbox_tags = local.has_controller ? var.workbox_tags : []

  ssh_tests = concat(
    # Human admins reach every managed tag as ops/dev, never root.
    [
      for tag in local.all_managed_tags : {
        src    = var.admin_group
        dst    = [tag]
        accept = [var.ops_user, var.dev_user]
        deny   = ["root"]
      }
    ],
    # Controller CANNOT SSH to itself as ops, dev, or root.
    [
      for ctrl in local.controller_tags : {
        src  = ctrl
        dst  = [ctrl]
        deny = [var.ops_user, var.dev_user, "root"]
      }
    ],
    # Controller reaches every workbox tag strictly as ops, never dev or root.
    [
      for tag in local.controller_workbox_tags : {
        src    = var.controller_tag
        dst    = [tag]
        accept = [var.ops_user]
        deny   = [var.dev_user, "root"]
      }
    ],
    # No workbox tag may SSH to the controller as ops, dev, or root.
    [
      for tag in local.controller_workbox_tags : {
        src  = tag
        dst  = [var.controller_tag]
        deny = [var.ops_user, var.dev_user, "root"]
      }
    ],
    # No lateral workbox-to-workbox SSH under any user role.
    [
      for tag in var.workbox_tags : {
        src  = tag
        dst  = var.workbox_tags
        deny = [var.ops_user, var.dev_user, "root"]
      }
    ],
  )

  network_tests = concat(
    [
      for tag in local.controller_workbox_tags : {
        src    = var.controller_tag
        accept = ["${tag}:22", "${tag}:${var.break_glass_ssh_port}"]
        deny   = ["${var.controller_tag}:22", "${var.controller_tag}:${var.break_glass_ssh_port}"]
      }
    ],
    [
      for tag in local.controller_workbox_tags : {
        src  = tag
        deny = ["${var.controller_tag}:22", "${var.controller_tag}:${var.break_glass_ssh_port}"]
      }
    ],
    [
      for tag in var.workbox_tags : {
        src = tag
        deny = flatten([
          for peer in var.workbox_tags : [
            "${peer}:22",
            "${peer}:${var.break_glass_ssh_port}",
          ]
        ])
      }
    ],
  )

  policy = {
    groups    = local.groups
    tagOwners = local.tag_owners
    grants    = local.acl_rules
    ssh       = local.ssh_rules
    sshTests  = local.ssh_tests
    tests     = local.network_tests
  }
}

check "policy_invariants" {
  assert {
    condition     = var.ops_user != var.dev_user
    error_message = "dev_user must be distinct from ops_user."
  }

  assert {
    condition     = var.controller_tag == null || !contains(var.workbox_tags, var.controller_tag)
    error_message = "workbox_tags must never include controller_tag."
  }
}

resource "tailscale_acl" "this" {
  count = var.manage_acl ? 1 : 0

  acl = jsonencode(local.policy)

  lifecycle {
    precondition {
      condition     = var.ops_user != var.dev_user
      error_message = "dev_user must be distinct from ops_user."
    }

    precondition {
      condition     = var.controller_tag == null || !contains(var.workbox_tags, var.controller_tag)
      error_message = "workbox_tags must never include controller_tag."
    }
  }
}
