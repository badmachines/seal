# Drop-in Tailscale SSH ACL caller (`seal` blueprint — Track C).
# Consumes the versioned `modules/tofu-tailscale-ops-ssh` module directly from Git.
# Omit `controller_tag` (defaults to `null`) for CI-only organizations without a
# persistent controller host, or set `manage_acl = false` to compose into an existing ACL.

module "ops_ssh" {
  source = "git::https://github.com/badmachines/seal.git//modules/tofu-tailscale-ops-ssh?ref=v0.8.0"

  admin_members  = ["<ADMIN_EMAIL>"]
  controller_tag = "tag:controller"
  workbox_tags   = ["tag:workbox"]
  manage_acl     = true
}

output "policy" {
  description = "Rendered Tailscale ACL policy object."
  value       = module.ops_ssh.policy
}
