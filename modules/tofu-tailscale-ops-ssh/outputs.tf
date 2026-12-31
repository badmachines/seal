output "ssh_rules" {
  description = "Tailscale SSH accept rules enforcing ops/dev separation with zero root access."
  value       = local.ssh_rules

  precondition {
    condition     = var.dev_user == null || var.ops_user != var.dev_user
    error_message = "dev_user must be distinct from ops_user."
  }

  precondition {
    condition     = var.controller_tag == null || !contains(var.workbox_tags, var.controller_tag)
    error_message = "workbox_tags must never include controller_tag."
  }
}

output "acl_rules" {
  description = "Tailscale grants allowing TCP 22 and break-glass OpenSSH port only from authorized sources."
  value       = local.acl_rules

  precondition {
    condition     = var.controller_tag == null || !contains(var.workbox_tags, var.controller_tag)
    error_message = "workbox_tags must never include controller_tag."
  }
}

output "ssh_tests" {
  description = "Tailscale sshTests assertions denying root, controller self-SSH, and lateral workbox SSH."
  value       = local.ssh_tests

  precondition {
    condition     = var.dev_user == null || var.ops_user != var.dev_user
    error_message = "dev_user must be distinct from ops_user."
  }

  precondition {
    condition     = var.controller_tag == null || !contains(var.workbox_tags, var.controller_tag)
    error_message = "workbox_tags must never include controller_tag."
  }
}

output "groups" {
  description = "Tailscale groups map containing admin_group -> admin_members."
  value       = local.groups
}

output "tag_owners" {
  description = "Tailscale tagOwners map granting admin_group ownership over managed tags."
  value       = local.tag_owners

  precondition {
    condition     = var.controller_tag == null || !contains(var.workbox_tags, var.controller_tag)
    error_message = "workbox_tags must never include controller_tag."
  }
}

output "policy" {
  description = "Complete Tailscale ACL policy object ready to merge or pass to jsonencode()."
  value       = local.policy

  precondition {
    condition     = var.dev_user == null || var.ops_user != var.dev_user
    error_message = "dev_user must be distinct from ops_user."
  }

  precondition {
    condition     = var.controller_tag == null || !contains(var.workbox_tags, var.controller_tag)
    error_message = "workbox_tags must never include controller_tag."
  }
}

output "policy_json" {
  description = "JSON-encoded Tailscale ACL policy string suitable for tailscale_acl.acl."
  value       = jsonencode(local.policy)

  precondition {
    condition     = var.dev_user == null || var.ops_user != var.dev_user
    error_message = "dev_user must be distinct from ops_user."
  }

  precondition {
    condition     = var.controller_tag == null || !contains(var.workbox_tags, var.controller_tag)
    error_message = "workbox_tags must never include controller_tag."
  }
}
