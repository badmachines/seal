# Offline OpenTofu unit tests for `ops-ssh-acl.tf`.
# Run without Tailscale API credentials:
#   tofu test

mock_provider "tailscale" {}

variables {
  admin_members        = ["admin@example.com"]
  admin_group          = "group:admin"
  controller_tag       = "tag:controller"
  workbox_tags         = ["tag:workbox", "tag:builder"]
  ops_user             = "ops"
  dev_user             = "dev"
  break_glass_ssh_port = 2222
}

run "admin_reaches_controller_and_workboxes_as_ops_never_root" {
  command = plan

  assert {
    condition = alltrue([
      for tag in concat([var.controller_tag], var.workbox_tags) : anytrue([
        for test in local.policy.sshTests :
        test.src == var.admin_group &&
        toset(test.dst) == toset([tag]) &&
        contains(test.accept, var.ops_user) &&
        contains(test.deny, "root")
      ])
    ])
    error_message = "group:admin must reach controller and every workbox tag as ops, never root."
  }
}

run "controller_reaches_workboxes_as_ops_never_root" {
  command = plan

  assert {
    condition = alltrue([
      for tag in var.workbox_tags : anytrue([
        for test in local.policy.sshTests :
        test.src == var.controller_tag &&
        toset(test.dst) == toset([tag]) &&
        toset(test.accept) == toset([var.ops_user]) &&
        contains(test.deny, "root")
      ])
    ])
    error_message = "tag:controller must reach every workbox tag strictly as ops, never root."
  }
}

run "controller_cannot_ssh_to_itself_as_ops_or_root" {
  command = plan

  assert {
    condition = !anytrue([
      for rule in local.policy.ssh :
      contains(rule.src, var.controller_tag) && contains(rule.dst, var.controller_tag)
    ])
    error_message = "tag:controller must never have an SSH accept rule targeting itself."
  }

  assert {
    condition = anytrue([
      for test in local.policy.sshTests :
      test.src == var.controller_tag &&
      toset(test.dst) == toset([var.controller_tag]) &&
      contains(test.deny, var.ops_user) &&
      contains(test.deny, "root")
    ])
    error_message = "sshTests must explicitly deny tag:controller -> ops@controller and root@controller."
  }
}

run "workboxes_cannot_ssh_to_controller" {
  command = plan

  assert {
    condition = !anytrue([
      for rule in local.policy.ssh :
      contains(rule.dst, var.controller_tag) && !contains(rule.src, var.admin_group)
    ])
    error_message = "Only group:admin may SSH to tag:controller."
  }

  assert {
    condition = alltrue([
      for tag in var.workbox_tags : anytrue([
        for test in local.policy.sshTests :
        test.src == tag &&
        toset(test.dst) == toset([var.controller_tag]) &&
        contains(test.deny, var.ops_user) &&
        contains(test.deny, "root")
      ])
    ])
    error_message = "Every workbox tag must be explicitly denied SSH to tag:controller."
  }
}

run "no_ssh_rule_ever_grants_root" {
  command = plan

  assert {
    condition = !anytrue([
      for rule in local.policy.ssh : contains(rule.users, "root")
    ])
    error_message = "No Tailscale SSH rule may ever grant access as root."
  }
}

run "break_glass_port_2222_restricted_to_admin_and_controller" {
  command = plan

  assert {
    condition = !anytrue([
      for grant in local.policy.grants :
      contains(grant.ip, "tcp:${var.break_glass_ssh_port}") &&
      !contains(grant.src, var.admin_group) &&
      !contains(grant.src, var.controller_tag)
    ])
    error_message = "Break-glass port 2222 must only be granted to group:admin and tag:controller."
  }

  assert {
    condition = alltrue([
      for tag in var.workbox_tags : anytrue([
        for test in local.policy.tests :
        test.src == tag &&
        contains(test.deny, "${var.controller_tag}:${var.break_glass_ssh_port}")
      ])
    ])
    error_message = "Workbox tags must be explicitly denied break-glass port 2222 on tag:controller."
  }
}
