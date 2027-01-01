#!/usr/bin/env python3
"""Validate `blueprint/`, `modules/`, reusable workflows, links, and public hygiene.

Runs in GitHub Actions CI (`ci.yml`) and locally before merging changes.
Uses Python 3.11+ standard library (`tomllib`, `ast`) plus PyYAML (`pyyaml`).
"""

from __future__ import annotations

import ast
import pathlib
import re
import sys
import tomllib
from typing import TYPE_CHECKING

import yaml

if TYPE_CHECKING:
    from collections.abc import Mapping

TomlValue = str | int | float | bool | list["TomlValue"] | dict[str, "TomlValue"]

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BLUEPRINT_DIR = REPO_ROOT / "blueprint"
MODULES_DIR = REPO_ROOT / "modules"
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"

REUSABLE_VERIFY = WORKFLOWS_DIR / "reusable-verify.yml"
REUSABLE_INFRA_APPLY = WORKFLOWS_DIR / "reusable-infra-apply.yml"
CI_WORKFLOW = WORKFLOWS_DIR / "ci.yml"

TAILSCALE_MODULE_DIR = MODULES_DIR / "tofu-tailscale-ops-ssh"

YAML_FILES = (
    BLUEPRINT_DIR / "repo" / ".sops.yaml",
    BLUEPRINT_DIR / "github-actions" / "sops-verify.yml",
    BLUEPRINT_DIR / "github-actions" / "infra-apply.yml",
    CI_WORKFLOW,
    REUSABLE_VERIFY,
    REUSABLE_INFRA_APPLY,
)

TOML_FILES = (
    BLUEPRINT_DIR / "repo" / ".seal.toml",
    BLUEPRINT_DIR / "repo" / "mise.toml",
    BLUEPRINT_DIR / "ansible" / "broker.toml.example",
)

MCP_PROXY_DIR = BLUEPRINT_DIR / "ansible" / "mcp-proxy"
CADDYFILE_EXAMPLE = MCP_PROXY_DIR / "Caddyfile.example"
CADDY_SERVICE_EXAMPLE = MCP_PROXY_DIR / "mcp-proxy-caddy.service.example"
GRAFANA_SERVICE_EXAMPLE = MCP_PROXY_DIR / "mcp-grafana@.service.example"

PYTHON_FILES = (pathlib.Path(__file__).resolve(),)

REQUIRED_FILES = (
    BLUEPRINT_DIR / "README.md",
    BLUEPRINT_DIR / "RECIPE.md",
    BLUEPRINT_DIR / "architecture.md",
    BLUEPRINT_DIR / "repo" / ".sops.yaml",
    BLUEPRINT_DIR / "repo" / ".seal.toml",
    BLUEPRINT_DIR / "repo" / "mise.toml",
    BLUEPRINT_DIR / "github-actions" / "sops-verify.yml",
    BLUEPRINT_DIR / "github-actions" / "infra-apply.yml",
    BLUEPRINT_DIR / "tofu-tailscale" / "main.tf",
    BLUEPRINT_DIR / "ansible" / "ops-admin-cutover.md",
    BLUEPRINT_DIR / "ansible" / "broker.toml.example",
    CADDYFILE_EXAMPLE,
    CADDY_SERVICE_EXAMPLE,
    GRAFANA_SERVICE_EXAMPLE,
    REUSABLE_VERIFY,
    REUSABLE_INFRA_APPLY,
    TAILSCALE_MODULE_DIR / "versions.tf",
    TAILSCALE_MODULE_DIR / "variables.tf",
    TAILSCALE_MODULE_DIR / "main.tf",
    TAILSCALE_MODULE_DIR / "outputs.tf",
    TAILSCALE_MODULE_DIR / "README.md",
    TAILSCALE_MODULE_DIR / "tests" / "ops_ssh_acl.tftest.hcl",
)

REMOVED_LEGACY_FILES = (
    BLUEPRINT_DIR / "ansible" / "sops-broker-policy.example.json",
    BLUEPRINT_DIR / "repo" / "scripts" / "verify-sops-recipients.py",
    BLUEPRINT_DIR / "repo" / "scripts" / "test_verify_sops_recipients.py",
    BLUEPRINT_DIR / "tofu-tailscale" / "ops-ssh-acl.tf",
    BLUEPRINT_DIR / "tofu-tailscale" / "ops-ssh-acl.tftest.hcl",
)

# Structural hygiene patterns that must NEVER appear in public files.
REAL_AGE_PUB_RE = re.compile(
    r"\bage1(?:(?:tag|se)1[02-9ac-hj-np-z]{59}|[02-9ac-hj-np-z]{58})\b"
)
REAL_AGE_SECRET_RE = re.compile(r"AGE-SECRET-KEY-1[A-Z0-9]{58}")
REAL_OP_ID_REF_RE = re.compile(r"op://[a-z2-7]{26}/[a-z2-7]{26}/")
REAL_TS_NET_RE = re.compile(r"\b([a-z0-9-]+)\.ts\.net\b", re.IGNORECASE)
EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,})\b"
)
SECRET_TOKEN_RE = re.compile(
    r"\b(?:ops_eyJ[A-Za-z0-9._-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
)
PRIVATE_ORG_REPO_RE = re.compile(r"github\.com/badmachines/([A-Za-z0-9_.-]+)")
WORKFLOW_RUN_INJECTION_RE = re.compile(r"\$\{\{[^}]*\b(?:inputs|github\.event)\.")
MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]+)?\)")

ALLOWED_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
ALLOWED_TS_TAILNETS = frozenset({"example", "tailnet-example"})
ALLOWED_BADMACHINES_REPOS = frozenset({"seal", "seal.git"})
SYSTEMD_UNIT_SUFFIXES = (".service", ".socket", ".timer", ".target")

REQUIRED_SYSTEMD_DIRECTIVES = (
    "CapabilityBoundingSet=CAP_SETUID CAP_SETGID",
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "NoNewPrivileges=yes",
    "LimitCORE=0",
    "ExecStart=/usr/local/bin/seal broker run --only ",
)

REQUIRED_CADDYFILE_DIRECTIVES = (
    "admin off",
    "auto_https off",
    "persist_config off",
    "handle /healthz",
    "handle /mcp",
    "flush_interval -1",
    "header_up Host {upstream_hostport}",
    "header_up Authorization {$EXAMPLE_MCP_AUTHORIZATION}",
)

REQUIRED_VERIFY_INPUTS = frozenset(
    {
        "seal_version",
        "runs_on",
        "strict",
        "secrets_dir",
        "require_recipients",
        "run_gitleaks",
        "gitleaks_version",
    }
)

REQUIRED_APPLY_INPUTS = frozenset(
    {
        "environment",
        "bundle",
        "working_directory",
        "mode",
        "tofu_version",
        "sops_version",
        "op_version",
        "seal_version",
        "runs_on",
        "plan_artifact_name",
        "plan_sha256",
        "tofu_extra_args",
        "op_workload_id",
        "op_environment_id",
    }
)


def _check_required_files(errors: list[str]) -> None:
    errors.extend(
        f"missing required file: {path.relative_to(REPO_ROOT)}"
        for path in REQUIRED_FILES
        if not path.is_file()
    )
    errors.extend(
        f"legacy file must be removed: {path.relative_to(REPO_ROOT)}"
        for path in REMOVED_LEGACY_FILES
        if path.exists()
    )


def _get_workflow_on(data: Mapping[object, object]) -> object:
    # PyYAML 1.1 parses unquoted `on:` keys as boolean True.
    if "on" in data:
        return data["on"]
    return data.get(True)


def _check_yaml_files(errors: list[str]) -> dict[pathlib.Path, dict[object, object]]:
    parsed: dict[pathlib.Path, dict[object, object]] = {}
    for path in YAML_FILES:
        rel = path.relative_to(REPO_ROOT).as_posix()
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as err:
            errors.append(f"{rel}: YAML parse error: {err}")
            continue

        if not isinstance(data, dict):
            errors.append(f"{rel}: expected YAML mapping at document root")
            continue

        parsed[path] = data
        if path.name == ".sops.yaml":
            rules = data.get("creation_rules")
            if not isinstance(rules, list) or len(rules) < 3:
                errors.append(f"{rel}: expected at least 3 creation_rules")

    return parsed


def _check_reusable_contract(
    path: pathlib.Path,
    rel: str,
    data: Mapping[object, object],
    wf_call: Mapping[object, object],
    errors: list[str],
) -> None:
    inputs = wf_call.get("inputs")
    input_names = set(inputs) if isinstance(inputs, dict) else set()
    if path == REUSABLE_VERIFY:
        missing = sorted(REQUIRED_VERIFY_INPUTS - input_names)
        if missing:
            errors.append(f"{rel}: missing required inputs: {missing}")
        if data.get("permissions") != {"contents": "read"}:
            errors.append(
                f"{rel}: reusable-verify must restrict permissions to {{contents: read}}"
            )
        if wf_call.get("secrets"):
            errors.append(f"{rel}: reusable-verify must accept zero secrets")
    elif path == REUSABLE_INFRA_APPLY:
        missing = sorted(REQUIRED_APPLY_INPUTS - input_names)
        if missing:
            errors.append(f"{rel}: missing required inputs: {missing}")
        secrets = wf_call.get("secrets")
        if (
            not isinstance(secrets, dict)
            or "OP_SERVICE_ACCOUNT_TOKEN" not in secrets
            or "OP_INTEGRATION_KEY" not in secrets
        ):
            errors.append(
                f"{rel}: must declare OP_SERVICE_ACCOUNT_TOKEN and OP_INTEGRATION_KEY secrets"
            )


def _check_workflow_run_injections(
    rel: str,
    jobs: Mapping[object, object],
    errors: list[str],
) -> None:
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            run_cmd = step.get("run")
            if not isinstance(run_cmd, str):
                continue
            errors.extend(
                f"{rel}: job {job_id!r} step {idx} interpolates untrusted "
                f"expression {match.group(0)!r} directly inside run:; pass via env:"
                for match in WORKFLOW_RUN_INJECTION_RE.finditer(run_cmd)
            )


def _load_workflow_mapping(
    path: pathlib.Path,
    rel: str,
    parsed_yaml: Mapping[pathlib.Path, dict[object, object]],
    errors: list[str],
) -> dict[object, object] | None:
    cached = parsed_yaml.get(path)
    if cached is not None:
        return cached
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as err:
        errors.append(f"{rel}: YAML parse error: {err}")
        return None
    if not isinstance(loaded, dict):
        errors.append(f"{rel}: expected YAML mapping at document root")
        return None
    return loaded


def _check_reusable_workflows(
    parsed_yaml: Mapping[pathlib.Path, dict[object, object]],
    errors: list[str],
) -> None:
    for path in sorted(WORKFLOWS_DIR.glob("reusable-*.yml")):
        rel = path.relative_to(REPO_ROOT).as_posix()
        data = _load_workflow_mapping(path, rel, parsed_yaml, errors)
        if data is None:
            continue

        on_block = _get_workflow_on(data)
        if not isinstance(on_block, dict) or "workflow_call" not in on_block:
            errors.append(f"{rel}: reusable workflow must declare on.workflow_call")
            continue

        wf_call = on_block["workflow_call"]
        if not isinstance(wf_call, dict):
            errors.append(f"{rel}: on.workflow_call must be a mapping")
            continue

        _check_reusable_contract(path, rel, data, wf_call, errors)

        jobs = data.get("jobs")
        if not isinstance(jobs, dict) or not jobs:
            errors.append(f"{rel}: expected at least one job")
            continue
        _check_workflow_run_injections(rel, jobs, errors)


def _check_blueprint_callers(errors: list[str]) -> None:
    verify_caller = (BLUEPRINT_DIR / "github-actions" / "sops-verify.yml").read_text(
        encoding="utf-8"
    )
    if "badmachines/seal/.github/workflows/reusable-verify.yml@" not in verify_caller:
        errors.append(
            "blueprint/github-actions/sops-verify.yml must call reusable-verify.yml"
        )

    apply_caller = (BLUEPRINT_DIR / "github-actions" / "infra-apply.yml").read_text(
        encoding="utf-8"
    )
    if "badmachines/seal/.github/workflows/reusable-infra-apply.yml@" not in apply_caller:
        errors.append(
            "blueprint/github-actions/infra-apply.yml must call reusable-infra-apply.yml"
        )

    tofu_caller = (BLUEPRINT_DIR / "tofu-tailscale" / "main.tf").read_text(
        encoding="utf-8"
    )
    expected_module = (
        "git::https://github.com/badmachines/seal.git//modules/tofu-tailscale-ops-ssh?ref="
    )
    if expected_module not in tofu_caller:
        errors.append(
            f"blueprint/tofu-tailscale/main.tf must source {expected_module!r}"
        )


def _check_broker_profiles(
    rel: str,
    profiles: dict[str, TomlValue],
    errors: list[str],
) -> None:
    if not profiles:
        errors.append(f"{rel}: [profiles] must declare at least one profile")
        return

    has_mcp_proxy_service = False
    for name, spec in profiles.items():
        if not isinstance(spec, dict):
            errors.append(f"{rel}: profiles.{name} must be a table")
            continue
        if not isinstance(spec.get("bundle"), str) or not spec["bundle"].startswith("/"):
            errors.append(f"{rel}: profiles.{name}.bundle must be an absolute path")
        allowed_cmds = spec.get("allowed_commands")
        if not isinstance(allowed_cmds, list) or not allowed_cmds:
            errors.append(f"{rel}: profiles.{name}.allowed_commands must be non-empty")
        if (
            spec.get("allowed_callers") == ["root"]
            and spec.get("target_user") == "mcp-proxy"
        ):
            has_mcp_proxy_service = True

    if not has_mcp_proxy_service:
        errors.append(
            f"{rel}: must include at least one mcp-proxy service profile "
            "(allowed_callers = ['root'], target_user = 'mcp-proxy')"
        )


def _check_broker_toml(rel: str, data: dict[str, TomlValue], errors: list[str]) -> None:
    if data.get("schema_version") != 1:
        errors.append(f"{rel}: schema_version must be 1")

    errors.extend(
        f"{rel}: missing required [{section}] table"
        for section in ("runtime", "policy", "profiles", "bundles")
        if not isinstance(data.get(section), dict)
    )

    runtime = data.get("runtime")
    if isinstance(runtime, dict):
        errors.extend(
            f"{rel}: runtime.{field} must be a non-empty string"
            for field in ("target_user", "target_home", "sops_binary")
            if not isinstance(runtime.get(field), str) or not runtime[field]
        )
        if runtime.get("no_new_privs") is not True:
            errors.append(f"{rel}: runtime.no_new_privs must be true")

    profiles = data.get("profiles")
    if isinstance(profiles, dict):
        _check_broker_profiles(rel, profiles, errors)

    bundles = data.get("bundles")
    if isinstance(bundles, dict) and (
        bundles.get("enabled") is not False or bundles.get("allow_write") is not False
    ):
        errors.append(
            f"{rel}: [bundles] must default to enabled = false and allow_write = false"
        )


def _check_toml_files(errors: list[str]) -> None:
    for path in TOML_FILES:
        rel = path.relative_to(REPO_ROOT).as_posix()
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as err:
            errors.append(f"{rel}: TOML parse error: {err}")
            continue

        if path.name == ".seal.toml":
            parity = data.get("parity")
            keys = data.get("keys")
            if not isinstance(parity, list) or not parity:
                errors.append(
                    f"{rel}: top-level `parity` must exist before any `[[keys]]` table"
                )
            if not isinstance(keys, list) or not keys:
                errors.append(f"{rel}: expected non-empty `[[keys]]` rules")
            else:
                errors.extend(
                    f"{rel}: keys[{idx}] must contain only path_regex and op_ref"
                    for idx, entry in enumerate(keys)
                    if not isinstance(entry, dict) or set(entry) != {"path_regex", "op_ref"}
                )
        elif path.name == "mise.toml":
            tools = data.get("tools")
            if not isinstance(tools, dict) or "github:badmachines/seal" not in tools:
                errors.append(f"{rel}: must pin github:badmachines/seal under [tools]")
        elif path.name == "broker.toml.example":
            _check_broker_toml(rel, data, errors)


def _check_mcp_proxy_templates(errors: list[str]) -> None:
    caddy_rel = CADDYFILE_EXAMPLE.relative_to(REPO_ROOT).as_posix()
    caddy_text = CADDYFILE_EXAMPLE.read_text(encoding="utf-8")
    errors.extend(
        f"{caddy_rel}: missing required directive {directive!r}"
        for directive in REQUIRED_CADDYFILE_DIRECTIVES
        if directive not in caddy_text
    )
    if "403" not in caddy_text or "Origin" not in caddy_text:
        errors.append(f"{caddy_rel}: must include Host/Origin 403 guards")

    for unit_path in (CADDY_SERVICE_EXAMPLE, GRAFANA_SERVICE_EXAMPLE):
        rel = unit_path.relative_to(REPO_ROOT).as_posix()
        text = unit_path.read_text(encoding="utf-8")
        errors.extend(
            f"{rel}: missing required systemd directive {directive!r}"
            for directive in REQUIRED_SYSTEMD_DIRECTIVES
            if directive not in text
        )


def _check_python_files(errors: list[str]) -> None:
    for path in PYTHON_FILES:
        rel = path.relative_to(REPO_ROOT).as_posix()
        try:
            source = path.read_text(encoding="utf-8")
            ast.parse(source, filename=str(path))
        except (OSError, SyntaxError) as err:
            errors.append(f"{rel}: Python syntax error: {err}")


def _check_markdown_links(errors: list[str]) -> None:
    md_paths = sorted(BLUEPRINT_DIR.rglob("*.md")) + sorted(MODULES_DIR.rglob("*.md"))
    for md_path in md_paths:
        rel = md_path.relative_to(REPO_ROOT).as_posix()
        text = md_path.read_text(encoding="utf-8")
        for match in MARKDOWN_LINK_RE.finditer(text):
            target = match.group(1).strip()
            if not target or target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (md_path.parent / target).resolve()
            if not resolved.exists():
                errors.append(f"{rel}: broken relative link target {target!r}")


def _check_skill_md(errors: list[str]) -> None:
    skill_path = REPO_ROOT / "SKILL.md"
    line_count = len(skill_path.read_text(encoding="utf-8").splitlines())
    if not (80 <= line_count <= 170):
        errors.append(f"SKILL.md must stay within 80..=170 lines, got {line_count}")


def _check_public_hygiene(errors: list[str]) -> None:
    files_to_scan: list[pathlib.Path] = []
    for root in (BLUEPRINT_DIR, MODULES_DIR, WORKFLOWS_DIR):
        files_to_scan.extend(
            sorted(
                p
                for p in root.rglob("*")
                if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
            )
        )
    files_to_scan.extend((REPO_ROOT / "README.md", REPO_ROOT / "SKILL.md"))

    for path in files_to_scan:
        rel = path.relative_to(REPO_ROOT).as_posix()
        text = path.read_text(encoding="utf-8")

        errors.extend(
            f"{rel}: real-looking age public key found ({match.group(0)[:14]}...); "
            "use explicit placeholders in public templates"
            for match in REAL_AGE_PUB_RE.finditer(text)
        )

        if REAL_AGE_SECRET_RE.search(text):
            errors.append(f"{rel}: real-looking AGE-SECRET-KEY found")

        if REAL_OP_ID_REF_RE.search(text):
            errors.append(f"{rel}: real-looking 26-char 1Password vault/item ID ref found")

        if SECRET_TOKEN_RE.search(text):
            errors.append(f"{rel}: secret token pattern found")

        errors.extend(
            f"{rel}: non-example .ts.net tailnet found: {match.group(0)!r}"
            for match in REAL_TS_NET_RE.finditer(text)
            if match.group(1).lower() not in ALLOWED_TS_TAILNETS
        )

        errors.extend(
            f"{rel}: non-example email domain found: {match.group(0)!r}"
            for match in EMAIL_RE.finditer(text)
            if match.group(1).lower() not in ALLOWED_EMAIL_DOMAINS
            and not match.group(1).lower().endswith(SYSTEMD_UNIT_SUFFIXES)
        )

        errors.extend(
            f"{rel}: unexpected badmachines repository link: {match.group(0)!r}"
            for match in PRIVATE_ORG_REPO_RE.finditer(text)
            if match.group(1).lower() not in ALLOWED_BADMACHINES_REPOS
        )


def main() -> int:
    """Run all blueprint, module, workflow, link, and public-hygiene checks."""
    errors: list[str] = []
    _check_required_files(errors)
    if not errors:
        parsed_yaml = _check_yaml_files(errors)
        _check_reusable_workflows(parsed_yaml, errors)
        _check_blueprint_callers(errors)
        _check_toml_files(errors)
        _check_mcp_proxy_templates(errors)
        _check_python_files(errors)
        _check_markdown_links(errors)
        _check_skill_md(errors)
        _check_public_hygiene(errors)

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"FAILED: {len(errors)} blueprint validation error(s).", file=sys.stderr)
        return 1

    print(
        "OK: all blueprint templates, reusable workflows, modules, links, "
        "and public-hygiene checks passed."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
