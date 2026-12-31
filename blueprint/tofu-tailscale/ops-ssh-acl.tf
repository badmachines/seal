# Drop-in Tailscale SSH ACL pattern (`seal` blueprint — Track C).
#
# Security invariants enforced declaratively and verified by `ops-ssh-acl.tftest.hcl`:
#   1. `group:admin` may SSH as `ops` (and optionally `dev`) to `tag:controller`
#      and every managed workbox tag — NEVER as `root`.
#   2. `tag:controller` may SSH as `ops` to managed workbox tags ONLY — NEVER
#      as `root`, and NEVER to `tag:controller` itself.
#   3. No managed workbox tag may SSH to `tag:controller` (in any user role).
#   4. Break-glass OpenSSH TCP port 2222 is reachable ONLY from `group:admin`
#      (to controller + workboxes) and `tag:controller` (to workboxes only).

terraform {
  required_version = ">= 1.7.0"

  required_providers {
    tailscale = {
      source  = "tailscale/tailscale"
      version = ">= 0.17.0"
    }
  }
}

variable "admin_members" {
  description = "Tailscale user logins belonging to group:admin (e.g. ['admin@example.com'])."
  type        = list(string)
  default     = ["<ADMIN_EMAIL>"]
}

variable "admin_group" {
  description = "Tailscale ACL group name for human infrastructure administrators."
  type        = string
  default     = "group:admin"
}

variable "controller_tag" {
  description = "Tailscale tag assigned to the Ansible/OpenTofu controller host."
  type        = string
  default     = "tag:controller"
}

variable "workbox_tags" {
  description = "Tailscale tags assigned to managed workboxes and Linux servers."
  type        = list(string)
  default     = ["tag:workbox"]

  validation {
    condition     = length(var.workbox_tags) > 0 && !contains(var.workbox_tags, var.controller_tag)
    error_message = "workbox_tags must be non-empty and must never include controller_tag."
  }
}

variable "ops_user" {
  description = "Dedicated administrative Unix user for host convergence."
  type        = string
  default     = "ops"

  validation {
    condition     = var.ops_user != "root" && var.ops_user != ""
    error_message = "ops_user must be a dedicated non-root administrative account."
  }
}

variable "dev_user" {
  description = "Unprivileged interactive developer / AI agent Unix user."
  type        = string
  default     = "dev"

  validation {
    condition     = var.dev_user != "root" && var.dev_user != var.ops_user && var.dev_user != ""
    error_message = "dev_user must be non-root and distinct from ops_user."
  }
}

variable "break_glass_ssh_port" {
  description = "Private OpenSSH break-glass TCP port with root-owned /etc/ssh/authorized_keys/%u."
  type        = number
  default     = 2222
}

locals {
  all_managed_tags = concat([var.controller_tag], var.workbox_tags)

  ssh_rules = [
    # Human administrators reach controller and workboxes as ops or dev (never root).
    {
      action = "accept"
      src    = [var.admin_group]
      dst    = local.all_managed_tags
      users  = [var.ops_user, var.dev_user]
    },
    # Controller reaches managed workboxes strictly as ops (never root, never itself).
    {
      action = "accept"
      src    = [var.controller_tag]
      dst    = var.workbox_tags
      users  = [var.ops_user]
    },
  ]

  grants = [
    # Tailscale SSH (TCP 22) + break-glass OpenSSH (TCP 2222) for human admins.
    {
      src = [var.admin_group]
      dst = local.all_managed_tags
      ip  = ["tcp:22", "tcp:${var.break_glass_ssh_port}"]
    },
    # Controller reaches workboxes on TCP 22 and break-glass TCP 2222 only.
    {
      src = [var.controller_tag]
      dst = var.workbox_tags
      ip  = ["tcp:22", "tcp:${var.break_glass_ssh_port}"]
    },
  ]

  ssh_tests = concat(
    [
      # Admin reaches controller as ops/dev, never root.
      {
        src    = var.admin_group
        dst    = [var.controller_tag]
        accept = [var.ops_user, var.dev_user]
        deny   = ["root"]
      },
      # Controller CANNOT SSH to itself as ops, dev, or root.
      {
        src  = var.controller_tag
        dst  = [var.controller_tag]
        deny = [var.ops_user, var.dev_user, "root"]
      },
    ],
    [
      # Admin reaches every workbox tag as ops/dev, never root.
      for tag in var.workbox_tags : {
        src    = var.admin_group
        dst    = [tag]
        accept = [var.ops_user, var.dev_user]
        deny   = ["root"]
      }
    ],
    [
      # Controller reaches every workbox tag strictly as ops, never dev or root.
      for tag in var.workbox_tags : {
        src    = var.controller_tag
        dst    = [tag]
        accept = [var.ops_user]
        deny   = [var.dev_user, "root"]
      }
    ],
    [
      # No workbox tag may SSH to the controller as ops, dev, or root.
      for tag in var.workbox_tags : {
        src  = tag
        dst  = [var.controller_tag]
        deny = [var.ops_user, var.dev_user, "root"]
      }
    ],
  )

  network_tests = concat(
    [
      for tag in var.workbox_tags : {
        src    = var.controller_tag
        accept = ["${tag}:22", "${tag}:${var.break_glass_ssh_port}"]
        deny   = ["${var.controller_tag}:22", "${var.controller_tag}:${var.break_glass_ssh_port}"]
      }
    ],
    [
      for tag in var.workbox_tags : {
        src  = tag
        deny = ["${var.controller_tag}:22", "${var.controller_tag}:${var.break_glass_ssh_port}"]
      }
    ],
  )

  policy = {
    groups = {
      (var.admin_group) = var.admin_members
    }
    tagOwners = {
      for tag in local.all_managed_tags : tag => [var.admin_group]
    }
    grants   = local.grants
    ssh      = local.ssh_rules
    sshTests = local.ssh_tests
    tests    = local.network_tests
  }
}

resource "tailscale_acl" "policy" {
  acl = jsonencode(local.policy)
}

output "policy" {
  description = "Rendered Tailscale ACL policy object for tofu test verification."
  value       = local.policy
}
