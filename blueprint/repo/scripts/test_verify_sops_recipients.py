#!/usr/bin/env python3
"""Unit tests for `verify-sops-recipients.py`."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest

SCRIPT_PATH = pathlib.Path(__file__).resolve().with_name("verify-sops-recipients.py")


class _ModuleLoadError(RuntimeError):
    """Raised when `verify-sops-recipients.py` cannot be imported by path."""


def _load_validator_module():
    spec = importlib.util.spec_from_file_location("verify_sops_recipients", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise _ModuleLoadError(SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


validator = _load_validator_module()

# Synthetic Bech32 test-only public keys (never real keys).
KEY_RECOVERY = "age1" + "q" * 58
KEY_OPS = "age1" + "p" * 58
KEY_CI_STAGING = "age1" + "z" * 58
KEY_SE_TAG = "age1tag1" + "r" * 59
KEY_SE_LEGACY = "age1se1" + "y" * 59

FAKE_ENC_STR = "ENC[AES256_GCM,data:YWJj,iv:MTIzNDU2Nzg5MDEy,tag:QUJDREVGR0hJSktMTU5P,type:str]"
FAKE_ENC_EMPTY = "ENC[AES256_GCM,data:,iv:MTIzNDU2Nzg5MDEy,tag:QUJDREVGR0hJSktMTU5P,type:str]"
FAKE_ENC_INT = "ENC[AES256_GCM,data:MTIz,iv:MTIzNDU2Nzg5MDEy,tag:QUJDREVGR0hJSktMTU5P,type:int]"


def _sops_meta(
    recipients: list[str],
    mac: str | None = FAKE_ENC_STR,
) -> dict[str, validator.JsonValue]:
    age_list: list[validator.JsonValue] = [
        {"recipient": key, "enc": "-----BEGIN AGE ENCRYPTED FILE-----"}
        for key in recipients
    ]
    meta: dict[str, validator.JsonValue] = {"age": age_list}
    if mac is not None:
        meta["mac"] = mac
    return meta


def _write_sops_yaml(repo_root: pathlib.Path, content: str) -> None:
    (repo_root / ".sops.yaml").write_text(content, encoding="utf-8")


def _write_json(
    path: pathlib.Path,
    payload: dict[str, validator.JsonValue],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


class AgeRecipientRegexTests(unittest.TestCase):
    """Verify exact Bech32 recipient lengths and prefix precedence."""

    def test_accepts_classic_native_tag_and_legacy_se(self) -> None:
        assert len(KEY_RECOVERY) == 62
        assert len(KEY_SE_TAG) == 67
        assert len(KEY_SE_LEGACY) == 66

        assert validator.is_valid_age_recipient(KEY_RECOVERY)
        assert validator.is_valid_age_recipient(KEY_SE_TAG)
        assert validator.is_valid_age_recipient(KEY_SE_LEGACY)

    def test_rejects_invalid_lengths_prefixes_chars_and_secrets(self) -> None:
        invalid_candidates = [
            "",
            "age1" + "q" * 57,
            "age1" + "q" * 59,
            "age1tag1" + "q" * 58,
            "age1tag1" + "q" * 60,
            "age1se1" + "q" * 58,
            "age1se1" + "q" * 60,
            "age1foo1" + "q" * 59,
            KEY_RECOVERY.upper(),
            KEY_SE_TAG.upper(),
            "age1" + "b" * 58,  # 'b' is not in the Bech32 alphabet
            "age1" + "i" * 58,  # 'i' is not in the Bech32 alphabet
            "age1" + "o" * 58,  # 'o' is not in the Bech32 alphabet
            "age1" + "1" * 58,  # '1' is not in the Bech32 data alphabet
            "AGE-SECRET-KEY-1" + "Q" * 58,
            "AGE-PLUGIN-SE-1" + "Q" * 58,
            f"{KEY_RECOVERY}\n",
            f" {KEY_RECOVERY}",
            "age1<58-char-bech32-recovery-public-key>",
        ]
        for candidate in invalid_candidates:
            with self.subTest(candidate=candidate):
                assert not validator.is_valid_age_recipient(candidate)


class RepositoryValidationTests(unittest.TestCase):
    """End-to-end validation of `.sops.yaml` rules and SOPS bundles."""

    def _base_sops_yaml(self) -> str:
        return f"""\
keys:
  recovery: &recovery {KEY_RECOVERY}
  tier0_se: &tier0_se {KEY_SE_TAG}
  ops: &ops {KEY_OPS}
  ci_staging: &ci_staging {KEY_CI_STAGING}

creation_rules:
  - path_regex: '^secrets/tier0/.*\\.sops\\.(json|yaml|yml)$'
    key_groups:
      - age:
          - *recovery
          - *tier0_se
  - path_regex: '^secrets/staging/.*\\.sops\\.(json|yaml|yml)$'
    age: "{KEY_RECOVERY}, {KEY_OPS}, {KEY_CI_STAGING}"
  - path_regex: '^secrets/legacy/.*\\.sops\\.yaml$'
    key_groups:
      - age:
          - *recovery
          - {KEY_SE_LEGACY}
"""

    def test_valid_json_and_yaml_bundles_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_sops_yaml(root, self._base_sops_yaml())
            (root / "secrets").mkdir()
            (root / "secrets" / "README.md").write_text("# Secrets\n", encoding="utf-8")

            _write_json(
                root / "secrets/tier0/control.sops.json",
                {
                    "CLOUD_TOKEN": FAKE_ENC_STR,
                    "EMPTY_OPT": FAKE_ENC_EMPTY,
                    "nested": {"PORT": FAKE_ENC_INT, "LIST": [FAKE_ENC_STR]},
                    "sops": _sops_meta([KEY_SE_TAG, KEY_RECOVERY]),
                },
            )
            _write_json(
                root / "secrets/staging/app.sops.json",
                {
                    "API_TOKEN": FAKE_ENC_STR,
                    "sops": _sops_meta([KEY_CI_STAGING, KEY_OPS, KEY_RECOVERY]),
                },
            )
            legacy_yaml = root / "secrets/legacy/old.sops.yaml"
            legacy_yaml.parent.mkdir(parents=True, exist_ok=True)
            legacy_yaml.write_text(
                f"TOKEN: {FAKE_ENC_STR}\n"
                f"sops:\n"
                f"  mac: {FAKE_ENC_STR}\n"
                f"  age:\n"
                f"    - recipient: {KEY_RECOVERY}\n"
                f"    - recipient: {KEY_SE_LEGACY}\n",
                encoding="utf-8",
            )

            report = validator.validate_repository(
                root,
                mandatory_recipients=[KEY_RECOVERY],
                min_bundles=3,
            )
            assert report.ok, f"unexpected errors: {report.errors}"
            assert report.rules_checked == 3
            assert report.bundles_checked == 3

    def test_detects_missing_mac_and_plaintext_leaves(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_sops_yaml(root, self._base_sops_yaml())
            _write_json(
                root / "secrets/staging/bad.sops.json",
                {
                    "GOOD": FAKE_ENC_STR,
                    "LEAKED": "plaintext-secret",
                    "nested": {"LIST": [FAKE_ENC_STR, 42]},
                    "sops": _sops_meta([KEY_RECOVERY, KEY_OPS, KEY_CI_STAGING], mac=None),
                },
            )

            report = validator.validate_repository(root)
            assert not report.ok
            joined = "\n".join(report.errors)
            assert "missing or invalid sops.mac" in joined
            assert "'LEAKED' is not SOPS AES256_GCM encrypted" in joined
            assert "'nested.LIST[1]' is not SOPS AES256_GCM encrypted" in joined
            assert "plaintext-secret" not in joined

    def test_detects_recipient_drift_and_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_sops_yaml(root, self._base_sops_yaml())
            # Missing KEY_CI_STAGING, duplicate KEY_OPS, unexpected KEY_SE_TAG
            _write_json(
                root / "secrets/staging/drift.sops.json",
                {
                    "API_TOKEN": FAKE_ENC_STR,
                    "sops": _sops_meta([KEY_RECOVERY, KEY_OPS, KEY_OPS, KEY_SE_TAG]),
                },
            )

            report = validator.validate_repository(root)
            assert not report.ok
            joined = "\n".join(report.errors)
            assert "duplicate age recipients" in joined
            assert "recipient drift" in joined
            assert KEY_CI_STAGING in joined
            assert KEY_SE_TAG in joined

    def test_rejects_unmatched_bundle_stray_file_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_sops_yaml(root, self._base_sops_yaml())
            _write_json(
                root / "secrets/unmatched/x.sops.json",
                {
                    "K": FAKE_ENC_STR,
                    "sops": _sops_meta([KEY_RECOVERY]),
                },
            )
            stray = root / "secrets/leak.env"
            stray.write_text("SECRET=oops\n", encoding="utf-8")
            link_path = root / "secrets/staging/link.sops.json"
            link_path.parent.mkdir(parents=True, exist_ok=True)
            link_path.symlink_to(stray)

            report = validator.validate_repository(root)
            assert not report.ok
            joined = "\n".join(report.errors)
            assert "matches no creation_rule" in joined
            assert "unencrypted or non-SOPS file" in joined
            assert "symlinks are disallowed" in joined

    def test_enforces_mandatory_recipient_and_redacts_private_key_in_sops_yaml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            fake_secret_key = "AGE-SECRET-KEY-1" + "Q" * 58
            _write_sops_yaml(
                root,
                f"""\
creation_rules:
  - path_regex: '^secrets/staging/.*\\.sops\\.json$'
    age: "{KEY_OPS}, {fake_secret_key}"
""",
            )
            report = validator.validate_repository(
                root,
                mandatory_recipients=[KEY_RECOVERY],
            )
            assert not report.ok
            joined = "\n".join(report.errors)
            assert "missing mandatory recipient" in joined
            assert "[REDACTED]" in joined
            assert fake_secret_key not in joined

    def test_cli_json_output_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            _write_sops_yaml(root, self._base_sops_yaml())
            _write_json(
                root / "secrets/tier0/a.sops.json",
                {
                    "K": FAKE_ENC_STR,
                    "sops": _sops_meta([KEY_RECOVERY, KEY_SE_TAG]),
                },
            )

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = validator.main(["--repo", str(root), "--json"])
            assert rc == 0
            parsed = json.loads(buf.getvalue())
            assert parsed["ok"]
            assert parsed["bundles_checked"] == 1

            bad_buf = io.StringIO()
            with contextlib.redirect_stdout(bad_buf):
                rc_bad = validator.main(
                    ["--repo", str(root), "--min-bundles", "2", "--json"]
                )
            assert rc_bad == 1
            bad_parsed = json.loads(bad_buf.getvalue())
            assert not bad_parsed["ok"]


if __name__ == "__main__":
    unittest.main()
