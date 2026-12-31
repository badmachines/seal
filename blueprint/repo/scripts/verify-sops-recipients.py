#!/usr/bin/env python3
"""Standalone zero-decryption SOPS recipient, MAC, and encrypted-leaf validator.

Validates:
1. `.sops.yaml` creation rules and every declared `age` recipient (classic
   62-char `age1...`, native tagged 67-char `age1tag1...`, and legacy plugin
   66-char `age1se1...`, matching the longer prefixes first).
2. Optional mandatory recipients (e.g., master recovery key) on every rule.
3. No stray unencrypted files or symlinks inside the configured secrets dir.
4. Every `.sops.{json,yaml,yml}` bundle matches a `.sops.yaml` creation rule,
   carries a valid AES-256-GCM `sops.mac`, encrypts 100% of leaf values, and
   has exact recipient parity with its matching `.sops.yaml` creation rule.

Dependencies: Python 3.10+ standard library and PyYAML (`pyyaml`).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import operator
import pathlib
import re
import sys
from typing import TYPE_CHECKING, TypeAlias

import yaml

if TYPE_CHECKING:
    from collections.abc import Sequence

# Match longer hardware/tagged recipients (`age1tag1...` = 67 chars,
# `age1se1...` = 66 chars) BEFORE classic 62-char X25519 (`age1...`).
# Uses the strict BIP-173 Bech32 data alphabet `[02-9ac-hj-np-z]`.
AGE_RECIPIENT_RE = re.compile(
    r"\Aage1(?:(?:tag|se)1[02-9ac-hj-np-z]{59}|[02-9ac-hj-np-z]{58})\Z"
)

SOPS_ENC_VALUE_RE = re.compile(
    r"\AENC\[AES256_GCM,data:[A-Za-z0-9+/=]*,iv:[A-Za-z0-9+/=]+,"
    r"tag:[A-Za-z0-9+/=]+,type:(?:str|int|float|bool|bytes)\]\Z"
)

BUNDLE_SUFFIXES = (".sops.json", ".sops.yaml", ".sops.yml")
ALLOWED_NON_BUNDLE_NAMES = frozenset({"README.md", "AGENTS.md", ".gitkeep"})

JsonScalar: TypeAlias = str | int | float | bool | None
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]


@dataclass(frozen=True)
class CreationRule:
    """A single compiled creation rule from `.sops.yaml`.

    Attributes:
        pattern: Raw `path_regex` string from `.sops.yaml`.
        regex: Compiled regular expression for matching repo-relative paths.
        recipients: Sorted, deduplicated expected `age` recipients.
    """

    pattern: str
    regex: re.Pattern[str]
    recipients: tuple[str, ...]


@dataclass(frozen=True)
class ValidationReport:
    """Structured result of validating a repository's SOPS configuration.

    Attributes:
        rules_checked: Number of `.sops.yaml` creation rules validated.
        bundles_checked: Number of SOPS bundles validated.
        errors: Deterministic list of human-readable error strings (never
            containing secret values or ciphertext snippets).
    """

    rules_checked: int
    bundles_checked: int
    errors: tuple[str, ...]

    @property
    def ok(self) -> bool:
        """Return True when zero validation errors were recorded."""
        return not self.errors


def is_valid_age_recipient(recipient: str) -> bool:
    """Return True iff `recipient` is a valid public age recipient.

    Accepts classic 62-char `age1...`, native tagged 67-char `age1tag1...`,
    and legacy plugin 66-char `age1se1...` public keys. Rejects private keys,
    uppercase tokens, invalid lengths, and non-Bech32 characters.
    """
    return AGE_RECIPIENT_RE.fullmatch(recipient) is not None


def _redact_recipient(raw: str) -> str:
    """Avoid echoing accidental private key material in error diagnostics."""
    upper = raw.upper()
    if (
        "AGE-SECRET-KEY" in upper
        or "AGE-PLUGIN-" in upper
        or "PRIVATE KEY" in upper
        or len(raw) > 128
        or any(ch.isspace() for ch in raw)
    ):
        return "[REDACTED]"
    return raw


def _collect_age_tokens(
    value: JsonValue,
    field_label: str,
    raw_tokens: list[str],
    errors: list[str],
) -> None:
    """Collect comma-separated recipient strings from a YAML string or list."""
    if isinstance(value, str):
        raw_tokens.extend(value.split(","))
        return
    if not isinstance(value, list):
        errors.append(f"{field_label} must be a list or string")
        return
    for item in value:
        if isinstance(item, str):
            raw_tokens.extend(item.split(","))
        else:
            errors.append(f"{field_label} recipient must be a string")


def _extract_rule_recipients(
    rule: dict[str, JsonValue],
    rule_label: str,
) -> tuple[list[str], list[str]]:
    """Extract and validate all `age` recipients declared on one rule."""
    raw_tokens: list[str] = []
    errors: list[str] = []

    key_groups = rule.get("key_groups")
    if key_groups is not None:
        if not isinstance(key_groups, list):
            errors.append(f".sops.yaml rule {rule_label}: key_groups must be a list")
        else:
            for group in key_groups:
                if not isinstance(group, dict):
                    errors.append(
                        f".sops.yaml rule {rule_label}: key_groups entry must be a mapping"
                    )
                    continue
                age_entries = group.get("age")
                if age_entries is not None:
                    _collect_age_tokens(
                        age_entries,
                        f".sops.yaml rule {rule_label}: key_groups[].age",
                        raw_tokens,
                        errors,
                    )

    legacy_age = rule.get("age")
    if legacy_age is not None:
        _collect_age_tokens(
            legacy_age,
            f".sops.yaml rule {rule_label}: age",
            raw_tokens,
            errors,
        )

    cleaned: list[str] = []
    for token in raw_tokens:
        stripped = token.strip()
        if not stripped:
            continue
        if not is_valid_age_recipient(stripped):
            errors.append(
                f".sops.yaml rule {rule_label}: invalid age recipient "
                f"{_redact_recipient(stripped)!r}"
            )
            continue
        cleaned.append(stripped)

    return sorted(set(cleaned)), errors


def _parse_single_rule(
    idx: int,
    entry: JsonValue,
    mandatory_set: set[str],
    errors: list[str],
) -> CreationRule | None:
    """Validate and compile one creation_rule entry from `.sops.yaml`."""
    if not isinstance(entry, dict):
        errors.append(f".sops.yaml creation_rules[{idx}] must be a mapping")
        return None

    pattern_val = entry.get("path_regex", ".*")
    if not isinstance(pattern_val, str) or not pattern_val:
        errors.append(
            f".sops.yaml creation_rules[{idx}]: path_regex must be a non-empty string"
        )
        return None

    try:
        compiled = re.compile(pattern_val)
    except re.error as err:
        errors.append(
            f".sops.yaml creation_rules[{idx}]: invalid path_regex {pattern_val!r}: {err}"
        )
        return None

    recipients, rule_errors = _extract_rule_recipients(entry, f"{pattern_val!r}")
    errors.extend(rule_errors)
    if not recipients:
        errors.append(
            f".sops.yaml rule {pattern_val!r}: declares zero valid age recipients"
        )
        return None

    missing_mandatory = sorted(mandatory_set - set(recipients))
    if missing_mandatory:
        errors.append(
            f".sops.yaml rule {pattern_val!r}: missing mandatory recipient(s): "
            f"{', '.join(missing_mandatory)}"
        )

    return CreationRule(
        pattern=pattern_val,
        regex=compiled,
        recipients=tuple(recipients),
    )


def load_sops_rules(
    sops_config_path: pathlib.Path,
    mandatory_recipients: Sequence[str] = (),
) -> tuple[list[CreationRule], list[str]]:
    """Parse `.sops.yaml` and validate all creation rules and age recipients."""
    errors = [
        f"invalid --mandatory-recipient {_redact_recipient(mandatory)!r}"
        for mandatory in mandatory_recipients
        if not is_valid_age_recipient(mandatory)
    ]

    if not sops_config_path.is_file():
        errors.append(f"missing .sops.yaml at {sops_config_path}")
        return [], errors

    try:
        raw_text = sops_config_path.read_text(encoding="utf-8")
        parsed = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as err:
        errors.append(f"failed to parse .sops.yaml: {err}")
        return [], errors

    if not isinstance(parsed, dict):
        errors.append(".sops.yaml root must be a YAML mapping")
        return [], errors

    raw_rules = parsed.get("creation_rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        errors.append(".sops.yaml must declare a non-empty creation_rules list")
        return [], errors

    mandatory_set = set(mandatory_recipients)
    rules: list[CreationRule] = []
    for idx, entry in enumerate(raw_rules):
        compiled_rule = _parse_single_rule(idx, entry, mandatory_set, errors)
        if compiled_rule is not None:
            rules.append(compiled_rule)

    return rules, errors


def _validate_encrypted_leaves(
    value: JsonValue,
    rel_path: str,
    key_path: str,
    errors: list[str],
) -> int:
    """Recursively verify every leaf value is SOPS AES-256-GCM encrypted.

    Returns the number of encrypted leaf values visited.
    """
    if isinstance(value, dict):
        if not value:
            errors.append(f"{rel_path}: empty mapping at {key_path}")
            return 0
        leaf_count = 0
        for child_key, child_val in value.items():
            child_path = f"{key_path}.{child_key}" if key_path else str(child_key)
            leaf_count += _validate_encrypted_leaves(
                child_val, rel_path, child_path, errors
            )
        return leaf_count

    if isinstance(value, list):
        if not value:
            errors.append(f"{rel_path}: empty list at {key_path}")
            return 0
        leaf_count = 0
        for idx, item in enumerate(value):
            child_path = f"{key_path}[{idx}]"
            leaf_count += _validate_encrypted_leaves(item, rel_path, child_path, errors)
        return leaf_count

    if isinstance(value, str) and SOPS_ENC_VALUE_RE.fullmatch(value) is not None:
        return 1

    errors.append(f"{rel_path}: leaf {key_path!r} is not SOPS AES256_GCM encrypted")
    return 0


def _load_bundle_document(
    bundle_path: pathlib.Path,
    rel_path: str,
) -> tuple[dict[str, JsonValue] | None, str | None]:
    """Load a `.sops.json` or `.sops.{yaml,yml}` document as a mapping."""
    try:
        raw = bundle_path.read_text(encoding="utf-8")
    except OSError as err:
        return None, f"{rel_path}: failed to read bundle: {err}"

    try:
        if rel_path.endswith(".sops.json"):
            doc = json.loads(raw)
        else:
            doc = yaml.safe_load(raw)
    except (json.JSONDecodeError, yaml.YAMLError) as err:
        return None, f"{rel_path}: failed to parse bundle: {err}"

    if not isinstance(doc, dict):
        return None, f"{rel_path}: bundle root must be a JSON object or YAML mapping"
    return doc, None


def _validate_bundle_recipients(
    sops_meta: dict[str, JsonValue],
    rel_path: str,
    matched_rule: CreationRule,
    errors: list[str],
) -> None:
    """Validate `sops.age` recipients and check exact parity with `.sops.yaml`."""
    age_entries = sops_meta.get("age")
    if not isinstance(age_entries, list) or not age_entries:
        errors.append(f"{rel_path}: missing or empty sops.age recipients list")
        return

    actual_recipients: list[str] = []
    for idx, entry in enumerate(age_entries):
        if not isinstance(entry, dict):
            errors.append(f"{rel_path}: sops.age[{idx}] must be a mapping")
            continue
        recipient = entry.get("recipient")
        if not isinstance(recipient, str) or not is_valid_age_recipient(recipient):
            shown = (
                _redact_recipient(recipient)
                if isinstance(recipient, str)
                else type(recipient).__name__
            )
            errors.append(
                f"{rel_path}: sops.age[{idx}] has invalid age recipient {shown!r}"
            )
            continue
        actual_recipients.append(recipient)

    if len(actual_recipients) != len(set(actual_recipients)):
        errors.append(f"{rel_path}: duplicate age recipients in sops.age metadata")

    expected_sorted = list(matched_rule.recipients)
    actual_sorted = sorted(set(actual_recipients))
    if actual_sorted != expected_sorted:
        missing = sorted(set(expected_sorted) - set(actual_sorted))
        extra = sorted(set(actual_sorted) - set(expected_sorted))
        details: list[str] = []
        if missing:
            details.append(f"missing={missing}")
        if extra:
            details.append(f"unexpected={extra}")
        errors.append(
            f"{rel_path}: recipient drift against rule {matched_rule.pattern!r} "
            f"({'; '.join(details)})"
        )


def validate_bundle(
    bundle_path: pathlib.Path,
    rel_path: str,
    rules: Sequence[CreationRule],
) -> list[str]:
    """Validate one SOPS bundle against `.sops.yaml` rules, MAC, and encryption."""
    matched_rule = next(
        (rule for rule in rules if rule.regex.search(rel_path) is not None),
        None,
    )
    if matched_rule is None:
        return [f"{rel_path}: matches no creation_rule in .sops.yaml"]

    doc, load_error = _load_bundle_document(bundle_path, rel_path)
    if load_error is not None or doc is None:
        return [load_error or f"{rel_path}: unreadable bundle"]

    sops_meta = doc.get("sops")
    if not isinstance(sops_meta, dict):
        return [f"{rel_path}: missing top-level 'sops' metadata mapping"]

    errors: list[str] = []
    mac_value = sops_meta.get("mac")
    if not isinstance(mac_value, str) or SOPS_ENC_VALUE_RE.fullmatch(mac_value) is None:
        errors.append(f"{rel_path}: missing or invalid sops.mac")

    _validate_bundle_recipients(sops_meta, rel_path, matched_rule, errors)

    secret_keys = [key for key in doc if key != "sops"]
    if not secret_keys:
        errors.append(f"{rel_path}: bundle contains zero secret keys")
        return errors

    total_leaves = sum(
        _validate_encrypted_leaves(doc[key], rel_path, str(key), errors)
        for key in secret_keys
    )
    if total_leaves == 0:
        errors.append(f"{rel_path}: bundle contains zero encrypted leaf values")

    return errors


def _classify_secret_entry(
    entry: pathlib.Path,
    repo_root: pathlib.Path,
    pending: list[pathlib.Path],
    bundles: list[tuple[pathlib.Path, str]],
    errors: list[str],
) -> None:
    """Classify one filesystem entry under `secrets_dir` without following symlinks."""
    rel_path = entry.relative_to(repo_root).as_posix()
    if entry.is_symlink():
        errors.append(f"{rel_path}: symlinks are disallowed under secrets dir")
    elif entry.is_dir():
        pending.append(entry)
    elif not entry.is_file():
        errors.append(f"{rel_path}: non-regular file under secrets dir")
    elif rel_path.endswith(BUNDLE_SUFFIXES):
        bundles.append((entry, rel_path))
    elif entry.name not in ALLOWED_NON_BUNDLE_NAMES:
        errors.append(f"{rel_path}: unencrypted or non-SOPS file under secrets dir")


def _discover_secret_files(
    repo_root: pathlib.Path,
    secrets_dir: pathlib.Path,
) -> tuple[list[tuple[pathlib.Path, str]], list[str]]:
    """Walk `secrets_dir` without following symlinks and classify all files."""
    bundles: list[tuple[pathlib.Path, str]] = []
    errors: list[str] = []

    if secrets_dir.is_symlink():
        return bundles, [f"secrets directory must not be a symlink: {secrets_dir}"]
    if not secrets_dir.exists():
        return bundles, errors
    if not secrets_dir.is_dir():
        return bundles, [f"secrets path is not a directory: {secrets_dir}"]

    pending: list[pathlib.Path] = [secrets_dir]
    while pending:
        current = pending.pop()
        for entry in sorted(current.iterdir(), key=operator.attrgetter("name")):
            _classify_secret_entry(entry, repo_root, pending, bundles, errors)

    bundles.sort(key=operator.itemgetter(1))
    return bundles, errors


def validate_repository(
    repo_root: pathlib.Path,
    secrets_subdir: str = "secrets",
    mandatory_recipients: Sequence[str] = (),
    min_bundles: int = 0,
) -> ValidationReport:
    """Validate `.sops.yaml` and all SOPS bundles inside `repo_root`."""
    resolved_root = repo_root.resolve()
    sops_config_path = resolved_root / ".sops.yaml"

    rules, errors = load_sops_rules(sops_config_path, mandatory_recipients)
    secrets_dir = resolved_root / secrets_subdir
    bundles, discovery_errors = _discover_secret_files(resolved_root, secrets_dir)
    errors.extend(discovery_errors)

    if len(bundles) < min_bundles:
        errors.append(
            f"expected at least {min_bundles} SOPS bundle(s) under "
            f"{secrets_subdir!r}, found {len(bundles)}"
        )

    for bundle_path, rel_path in bundles:
        errors.extend(validate_bundle(bundle_path, rel_path, rules))

    return ValidationReport(
        rules_checked=len(rules),
        bundles_checked=len(bundles),
        errors=tuple(errors),
    )


def _parse_args(argv: Sequence[str]) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Verify .sops.yaml recipients (age1..., age1tag1..., age1se1...), "
            "sops.mac, 100% encrypted leaves, and exact bundle recipient parity."
        )
    )
    parser.add_argument(
        "--repo",
        type=pathlib.Path,
        default=pathlib.Path(),
        help="Repository root containing .sops.yaml (default: current directory).",
    )
    parser.add_argument(
        "--secrets-dir",
        default="secrets",
        help="Repo-relative directory to scan for SOPS bundles (default: secrets).",
    )
    parser.add_argument(
        "--mandatory-recipient",
        action="append",
        default=[],
        help="Age public recipient required on every creation_rule (repeatable).",
    )
    parser.add_argument(
        "--min-bundles",
        type=int,
        default=0,
        help="Fail if fewer than N SOPS bundles are found (default: 0).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit machine-readable JSON output.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning 0 on pass and 1 on any validation error."""
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    report = validate_repository(
        repo_root=args.repo,
        secrets_subdir=args.secrets_dir,
        mandatory_recipients=args.mandatory_recipient,
        min_bundles=args.min_bundles,
    )

    if args.json_output:
        payload = {
            "ok": report.ok,
            "rules_checked": report.rules_checked,
            "bundles_checked": report.bundles_checked,
            "errors": list(report.errors),
        }
        print(json.dumps(payload, indent=2))
    elif report.ok:
        print(
            f"OK: verified {report.rules_checked} .sops.yaml rule(s) and "
            f"{report.bundles_checked} SOPS bundle(s)."
        )
    else:
        for err in report.errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(
            f"FAILED: {len(report.errors)} error(s) across "
            f"{report.rules_checked} rule(s) and {report.bundles_checked} bundle(s).",
            file=sys.stderr,
        )

    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
