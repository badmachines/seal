variable "admin_members" {
  description = "Tailscale user logins belonging to admin_group (e.g. ['admin@example.com'])."
  type        = list(string)
  nullable    = false

  validation {
    condition     = length(var.admin_members) > 0 && alltrue([for m in var.admin_members : trimspace(m) != ""])
    error_message = "admin_members must contain at least one non-empty Tailscale user login."
  }
}

variable "admin_group" {
  description = "Tailscale ACL group name for human infrastructure administrators."
  type        = string
  default     = "group:admin"
  nullable    = false

  validation {
    condition     = startswith(var.admin_group, "group:") && length(var.admin_group) > 6
    error_message = "admin_group must start with 'group:' and include a non-empty group name."
  }
}

variable "controller_tag" {
  description = "Optional Tailscale tag assigned to the Ansible/OpenTofu controller host. Set to null for CI-only organizations without a persistent controller host."
  type        = string
  default     = null
  nullable    = true

  validation {
    condition     = var.controller_tag == null || (startswith(var.controller_tag, "tag:") && length(var.controller_tag) > 4)
    error_message = "controller_tag must be null or a valid Tailscale tag starting with 'tag:'."
  }
}

variable "workbox_tags" {
  description = "Tailscale tags assigned to managed workboxes and Linux servers."
  type        = list(string)
  default     = ["tag:workbox"]
  nullable    = false

  validation {
    condition     = length(var.workbox_tags) > 0 && alltrue([for t in var.workbox_tags : startswith(t, "tag:") && length(t) > 4])
    error_message = "workbox_tags must be non-empty and every entry must start with 'tag:'."
  }
}

variable "ops_user" {
  description = "Dedicated non-root administrative Unix user for host convergence."
  type        = string
  default     = "ops"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z_][a-z0-9_-]{0,31}$", var.ops_user)) && var.ops_user != "root"
    error_message = "ops_user must be a valid non-root POSIX username (e.g. 'ops'; autogroup:* and root are disallowed)."
  }
}

variable "dev_user" {
  description = "Optional unprivileged interactive developer / AI agent Unix user. Set to null for ops-only hosts without a dev user."
  type        = string
  default     = "dev"
  nullable    = true

  validation {
    condition     = var.dev_user == null || (can(regex("^[a-z_][a-z0-9_-]{0,31}$", var.dev_user)) && var.dev_user != "root")
    error_message = "dev_user must be null or a valid non-root POSIX username (e.g. 'dev'; autogroup:* and root are disallowed)."
  }
}

variable "break_glass_ssh_port" {
  description = "Private OpenSSH break-glass TCP port backed by root-owned /etc/ssh/authorized_keys/%u."
  type        = number
  default     = 2222
  nullable    = false

  validation {
    condition     = var.break_glass_ssh_port >= 1 && var.break_glass_ssh_port <= 65535 && floor(var.break_glass_ssh_port) == var.break_glass_ssh_port
    error_message = "break_glass_ssh_port must be an integer TCP port between 1 and 65535."
  }
}

variable "manage_acl" {
  description = "When true, manage the tailscale_acl resource directly. When false (default), emit policy fragments via outputs so callers can merge into an existing tailscale_acl."
  type        = bool
  default     = false
  nullable    = false
}
