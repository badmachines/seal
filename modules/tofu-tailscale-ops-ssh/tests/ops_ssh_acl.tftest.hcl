# Offline OpenTofu unit tests for `modules/tofu-tailscale-ops-ssh`.
# Run without Tailscale API credentials:
#   tofu -chdir=modules/tofu-tailscale-ops-ssh init -backend=false
#   tofu -chdir=modules/tofu-tailscale-ops-ssh test

mock_provider "tailscale" {}

variables {
  admin_members        = ["admin@example.com"]
  admin_group          = "group:admin"
  controller_tag       = "tag:controller"
  workbox_tags         = ["tag:workbox", "tag:builder"]
  ops_user             = "ops"
  dev_user             = "dev"
  break_glass_ssh_port = 2222
  manage_acl           = true
}

run "with_controller_standalone_invariants" {
  command = plan

  assert {
    condition     = length(tailscale_acl.this) == 1
    error_message = "manage_acl = true must create exactly one tailscale_acl.this resource."
  }

  assert {
    condition     = tailscale_acl.this[0].acl == output.policy_json
    error_message = "tailscale_acl.this[0].acl must match output.policy_json."
  }

  # Admin member logins reach controller and every workbox tag as ops/dev, never root
  # (using concrete member logins instead of group:* per Tailscale #11790).
  assert {
    condition = alltrue(flatten([
      for member in var.admin_members : [
        for tag in concat([var.controller_tag], var.workbox_tags) : anytrue([
          for test in output.ssh_tests :
          test.src == member &&
          toset(test.dst) == toset([tag]) &&
          contains(test.accept, var.ops_user) &&
          contains(test.accept, var.dev_user) &&
          contains(test.deny, "root")
        ])
      ]
    ]))
    error_message = "Every admin member must reach controller and every workbox tag as ops/dev, never root."
  }

  # Controller reaches every workbox tag strictly as ops, never dev or root.
  assert {
    condition = alltrue([
      for tag in var.workbox_tags : anytrue([
        for test in output.ssh_tests :
        test.src == var.controller_tag &&
        toset(test.dst) == toset([tag]) &&
        toset(test.accept) == toset([var.ops_user]) &&
        contains(test.deny, var.dev_user) &&
        contains(test.deny, "root")
      ])
    ])
    error_message = "tag:controller must reach every workbox tag strictly as ops, never dev or root."
  }

  # Controller CANNOT SSH to itself as ops, dev, or root.
  assert {
    condition = !anytrue([
      for rule in output.ssh_rules :
      contains(rule.src, var.controller_tag) && contains(rule.dst, var.controller_tag)
    ])
    error_message = "tag:controller must never have an SSH accept rule targeting itself."
  }

  assert {
    condition = anytrue([
      for test in output.ssh_tests :
      test.src == var.controller_tag &&
      toset(test.dst) == toset([var.controller_tag]) &&
      contains(test.deny, var.ops_user) &&
      contains(test.deny, var.dev_user) &&
      contains(test.deny, "root")
    ])
    error_message = "ssh_tests must explicitly deny tag:controller -> ops@controller, dev@controller, and root@controller."
  }

  # No workbox tag may SSH to controller.
  assert {
    condition = !anytrue([
      for rule in output.ssh_rules :
      contains(rule.dst, var.controller_tag) && !contains(rule.src, var.admin_group)
    ])
    error_message = "Only group:admin may SSH to tag:controller."
  }

  assert {
    condition = alltrue([
      for tag in var.workbox_tags : anytrue([
        for test in output.ssh_tests :
        test.src == tag &&
        toset(test.dst) == toset([var.controller_tag]) &&
        contains(test.deny, var.ops_user) &&
        contains(test.deny, "root")
      ])
    ])
    error_message = "Every workbox tag must be explicitly denied SSH to tag:controller."
  }

  # Zero root SSH anywhere.
  assert {
    condition = !anytrue([
      for rule in output.ssh_rules : contains(rule.users, "root")
    ])
    error_message = "No Tailscale SSH rule may ever grant access as root."
  }

  # Break-glass port 2222 restricted to admin_group and controller_tag, and accept network tests set proto = "tcp".
  assert {
    condition = !anytrue([
      for grant in output.acl_rules :
      contains(grant.ip, "tcp:${var.break_glass_ssh_port}") &&
      !contains(grant.src, var.admin_group) &&
      !contains(grant.src, var.controller_tag)
    ])
    error_message = "Break-glass port must only be granted to admin_group and controller_tag."
  }

  assert {
    condition = alltrue([
      for tag in var.workbox_tags : anytrue([
        for test in output.policy.tests :
        test.src == var.controller_tag &&
        try(test.proto, "") == "tcp" &&
        contains(try(test.accept, []), "${tag}:22") &&
        contains(try(test.accept, []), "${tag}:${var.break_glass_ssh_port}")
      ])
    ])
    error_message = "Controller network accept tests must explicitly set proto = 'tcp' (Tailscale #5212)."
  }
}

run "composition_mode_creates_no_acl_resource" {
  command = plan

  variables {
    manage_acl = false
  }

  assert {
    condition     = length(tailscale_acl.this) == 0
    error_message = "manage_acl = false must not create tailscale_acl.this."
  }

  assert {
    condition     = length(output.ssh_rules) == 2 && length(output.acl_rules) == 2
    error_message = "Composition mode must still emit ssh_rules and acl_rules outputs."
  }

  assert {
    condition     = output.groups[var.admin_group][0] == "admin@example.com" && contains(keys(output.tag_owners), "tag:controller")
    error_message = "Composition mode must emit groups and tag_owners outputs."
  }

  assert {
    condition     = can(jsondecode(output.policy_json))
    error_message = "policy_json must be valid JSON."
  }
}

run "ci_only_without_controller_mode" {
  command = plan

  variables {
    controller_tag = null
    workbox_tags   = ["tag:workbox"]
    manage_acl     = true
  }

  assert {
    condition     = length(tailscale_acl.this) == 1
    error_message = "CI-only mode with manage_acl = true must create tailscale_acl.this."
  }

  assert {
    condition     = length(output.ssh_rules) == 1 && length(output.acl_rules) == 1
    error_message = "CI-only mode (controller_tag = null) must emit only admin_group rules."
  }

  assert {
    condition     = toset(keys(output.tag_owners)) == toset(["tag:workbox"])
    error_message = "CI-only mode must only own workbox_tags."
  }

  assert {
    condition = anytrue([
      for test in output.ssh_tests :
      test.src == "admin@example.com" &&
      toset(test.dst) == toset(["tag:workbox"]) &&
      contains(test.accept, var.ops_user) &&
      contains(test.deny, "root")
    ])
    error_message = "CI-only mode must verify admin reaches workbox as ops and never root."
  }

  assert {
    condition = anytrue([
      for test in output.ssh_tests :
      test.src == "tag:workbox" &&
      toset(test.dst) == toset(["tag:workbox"]) &&
      contains(test.deny, var.ops_user) &&
      contains(test.deny, "root")
    ])
    error_message = "CI-only mode must explicitly deny lateral workbox SSH."
  }

  assert {
    condition = !anytrue([
      for rule in output.ssh_rules : contains(rule.users, "root")
    ])
    error_message = "CI-only mode must never grant root SSH."
  }
}

run "ops_only_without_dev_user" {
  command = plan

  variables {
    dev_user   = null
    manage_acl = true
  }

  assert {
    condition = alltrue([
      for rule in output.ssh_rules : toset(rule.users) == toset([var.ops_user])
    ])
    error_message = "When dev_user = null, SSH rules must grant only ops_user."
  }

  assert {
    condition = anytrue([
      for test in output.ssh_tests :
      test.src == "admin@example.com" &&
      toset(test.dst) == toset(["tag:workbox"]) &&
      toset(test.accept) == toset([var.ops_user]) &&
      contains(test.deny, "root")
    ])
    error_message = "When dev_user = null, admin ssh_tests must accept only ops_user and deny root."
  }
}

run "rejects_root_as_ops_user" {
  command = plan

  variables {
    ops_user = "root"
  }

  expect_failures = [
    var.ops_user,
  ]
}

run "rejects_autogroup_nonroot_as_ops_user" {
  command = plan

  variables {
    ops_user = "autogroup:nonroot"
  }

  expect_failures = [
    var.ops_user,
  ]
}

run "rejects_root_as_dev_user" {
  command = plan

  variables {
    dev_user = "root"
  }

  expect_failures = [
    var.dev_user,
  ]
}

run "rejects_padded_root_as_dev_user" {
  command = plan

  variables {
    dev_user = " root "
  }

  expect_failures = [
    var.dev_user,
  ]
}

run "rejects_controller_inside_workbox_tags_standalone" {
  command = plan

  variables {
    controller_tag = "tag:controller"
    workbox_tags   = ["tag:controller", "tag:workbox"]
    manage_acl     = true
  }

  expect_failures = [
    check.policy_invariants,
    tailscale_acl.this,
    output.ssh_rules,
    output.acl_rules,
    output.ssh_tests,
    output.tag_owners,
    output.policy,
    output.policy_json,
  ]
}

run "rejects_controller_inside_workbox_tags_composition" {
  command = plan

  variables {
    controller_tag = "tag:controller"
    workbox_tags   = ["tag:controller", "tag:workbox"]
    manage_acl     = false
  }

  expect_failures = [
    check.policy_invariants,
    output.ssh_rules,
    output.acl_rules,
    output.ssh_tests,
    output.tag_owners,
    output.policy,
    output.policy_json,
  ]
}

run "rejects_same_ops_and_dev_user_composition" {
  command = plan

  variables {
    ops_user   = "ops"
    dev_user   = "ops"
    manage_acl = false
  }

  expect_failures = [
    check.policy_invariants,
    output.ssh_rules,
    output.ssh_tests,
    output.policy,
    output.policy_json,
  ]
}

run "rejects_invalid_controller_tag" {
  command = plan

  variables {
    controller_tag = "controller-without-prefix"
  }

  expect_failures = [
    var.controller_tag,
  ]
}
