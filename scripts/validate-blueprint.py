#!/usr/bin/env python3
"""Validate `blueprint/` templates, syntax, unit tests, links, and public hygiene.

Runs in GitHub Actions CI (`ci.yml`) and locally before merging changes to
`blueprint/`. Uses Python 3.11+ standard library (`tomllib`, `ast`,
`unittest`) plus PyYAML (`pyyaml`).
"""

from __future__ import annotations

import ast
import pathlib
import re
import sys
import tomllib
import unittest

import yaml

TomlValue = str | int | float | bool | list["TomlValue"] | dict[str, "TomlValue"]

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BLUEPRINT_DIR = REPO_ROOT / "blueprint"

YAML_FILES = (
    BLUEPRINT_DIR / "repo" / ".sops.yaml",
    BLUEPRINT_DIR / "github-actions" / "sops-verify.yml",
    BLUEPRINT_DIR / "github-actions" / "infra-apply.yml",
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

PYTHON_FILES = (
    BLUEPRINT_DIR / "repo" / "scripts" / "verify-sops-recipients.py",
    BLUEPRINT_DIR / "repo" / "scripts" / "test_verify_sops_recipients.py",
    pathlib.Path(__file__).resolve(),
)

REQUIRED_BLUEPRINT_FILES = (
    BLUEPRINT_DIR / "README.md",
    BLUEPRINT_DIR / "architecture.md",
    BLUEPRINT_DIR / "repo" / ".sops.yaml",
    BLUEPRINT_DIR / "repo" / ".seal.toml",
    BLUEPRINT_DIR / "repo" / "mise.toml",
    BLUEPRINT_DIR / "repo" / "scripts" / "verify-sops-recipients.py",
    BLUEPRINT_DIR / "repo" / "scripts" / "test_verify_sops_recipients.py",
    BLUEPRINT_DIR / "github-actions" / "sops-verify.yml",
    BLUEPRINT_DIR / "github-actions" / "infra-apply.yml",
    BLUEPRINT_DIR / "tofu-tailscale" / "ops-ssh-acl.tf",
    BLUEPRINT_DIR / "tofu-tailscale" / "ops-ssh-acl.tftest.hcl",
    BLUEPRINT_DIR / "ansible" / "ops-admin-cutover.md",
    BLUEPRINT_DIR / "ansible" / "broker.toml.example",
    CADDYFILE_EXAMPLE,
    CADDY_SERVICE_EXAMPLE,
    GRAFANA_SERVICE_EXAMPLE,
)

# Structural hygiene patterns that must NEVER appear in public blueprint files.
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
MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]+)?\)")

ALLOWED_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
ALLOWED_TS_TAILNETS = frozenset({"example", "tailnet-example"})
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


def _check_required_files(errors: list[str]) -> None:
    errors.extend(
        f"missing required blueprint file: {path.relative_to(REPO_ROOT)}"
        for path in REQUIRED_BLUEPRINT_FILES
        if not path.is_file()
    )
    legacy_json = BLUEPRINT_DIR / "ansible" / "sops-broker-policy.example.json"
    if legacy_json.exists():
        errors.append(
            f"legacy file must be removed: {legacy_json.relative_to(REPO_ROOT)}"
        )


def _check_yaml_files(errors: list[str]) -> None:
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

        if path.name == ".sops.yaml":
            rules = data.get("creation_rules")
            if not isinstance(rules, list) or len(rules) < 3:
                errors.append(f"{rel}: expected at least 3 creation_rules")


def _check_broker_toml(rel: str, data: dict[str, TomlValue], errors: list[str]) -> None:
    if data.get("schema_version") != 1:
        errors.append(f"{rel}: schema_version must be 1")

    for section in ("runtime", "policy", "profiles", "bundles"):
        if not isinstance(data.get(section), dict):
            errors.append(f"{rel}: missing required [{section}] table")

    runtime = data.get("runtime")
    if isinstance(runtime, dict):
        for field in ("target_user", "target_home", "sops_binary"):
            if not isinstance(runtime.get(field), str) or not runtime[field]:
                errors.append(f"{rel}: runtime.{field} must be a non-empty string")
        if runtime.get("no_new_privs") is not True:
            errors.append(f"{rel}: runtime.no_new_privs must be true")

    profiles = data.get("profiles")
    if isinstance(profiles, dict):
        if not profiles:
            errors.append(f"{rel}: [profiles] must declare at least one profile")
        has_mcp_proxy_service = False
        for name, spec in profiles.items():
            if not isinstance(spec, dict):
                errors.append(f"{rel}: profiles.{name} must be a table")
                continue
            if not isinstance(spec.get("bundle"), str) or not spec["bundle"].startswith("/"):
                errors.append(f"{rel}: profiles.{name}.bundle must be an absolute path")
            allowed_cmds = spec.get("allowed_commands")
            if not isinstance(allowed_cmds, list) or not allowed_cmds:
                errors.append(
                    f"{rel}: profiles.{name}.allowed_commands must be non-empty"
                )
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

    bundles = data.get("bundles")
    if isinstance(bundles, dict):
        if bundles.get("enabled") is not False or bundles.get("allow_write") is not False:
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
    for md_path in sorted(BLUEPRINT_DIR.rglob("*.md")):
        rel = md_path.relative_to(REPO_ROOT).as_posix()
        text = md_path.read_text(encoding="utf-8")
        for match in MARKDOWN_LINK_RE.finditer(text):
            target = match.group(1).strip()
            if not target or target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (md_path.parent / target).resolve()
            if not resolved.exists():
                errors.append(f"{rel}: broken relative link target {target!r}")


def _check_public_hygiene(errors: list[str]) -> None:
    files_to_scan = sorted(
        p
        for p in BLUEPRINT_DIR.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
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


def _run_recipient_validator_tests(errors: list[str]) -> None:
    test_dir = BLUEPRINT_DIR / "repo" / "scripts"
    suite = unittest.defaultTestLoader.discover(
        start_dir=str(test_dir),
        pattern="test_verify_sops_recipients.py",
    )
    if suite.countTestCases() == 0:
        errors.append("no unit tests discovered in blueprint/repo/scripts")
        return

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    if not result.wasSuccessful():
        errors.append(
            f"blueprint unit tests failed: {len(result.failures)} failure(s), "
            f"{len(result.errors)} error(s)"
        )


def main() -> int:
    """Run all blueprint validations and return 0 on pass or 1 on failure."""
    errors: list[str] = []
    _check_required_files(errors)
    if not errors:
        _check_yaml_files(errors)
        _check_toml_files(errors)
        _check_mcp_proxy_templates(errors)
        _check_python_files(errors)
        _check_markdown_links(errors)
        _check_public_hygiene(errors)
        _run_recipient_validator_tests(errors)

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"FAILED: {len(errors)} blueprint validation error(s).", file=sys.stderr)
        return 1

    print("OK: all blueprint templates, unit tests, links, and public-hygiene checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
