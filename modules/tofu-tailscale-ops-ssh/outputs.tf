output "ssh_rules" {
  description = "Tailscale SSH accept rules enforcing ops/dev separation with zero root access."
  value       = local.ssh_rules
}

output "acl_rules" {
  description = "Tailscale grants allowing TCP 22 and break-glass OpenSSH port only from authorized sources."
  value       = local.acl_rules
}

output "ssh_tests" {
  description = "Tailscale sshTests assertions denying root, controller self-SSH, and lateral workbox SSH."
  value       = local.ssh_tests
}

output "groups" {
  description = "Tailscale groups map containing admin_group -> admin_members."
  value       = local.groups
}

output "tag_owners" {
  description = "Tailscale tagOwners map granting admin_group ownership over managed tags."
  value       = local.tag_owners
}

output "policy" {
  description = "Complete Tailscale ACL policy object ready to merge or pass to jsonencode()."
  value       = local.policy
}

output "policy_json" {
  description = "JSON-encoded Tailscale ACL policy string suitable for tailscale_acl.acl."
  value       = jsonencode(local.policy)
}
