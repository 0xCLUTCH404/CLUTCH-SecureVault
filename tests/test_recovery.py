import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from recovery import create_baseline, check_recovery, load_baseline, name_key
from studio_common import export_report
from studio_core import operations
from vault_files import MAGIC, fingerprint, publish_backup


def ciphertext(marker):
    return MAGIC + bytes([marker]) * 56


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source = self.root / "source"; self.source.mkdir()
        self.backup = self.root / "backup"; self.backup.mkdir()
        self.baseline = self.root / "baseline.json"
        self.a = self.source / "alpha.vault"; self.a.write_bytes(ciphertext(1))
        self.b = self.source / "beta.vault"; self.b.write_bytes(ciphertext(2))
        self.backend = Mock(side_effect=self.verify)

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def verify(action, source, destination, password, confirmation):
        assert action == "verify" and destination == "" and confirmation == ""
        raw = Path(source).read_bytes()
        valid = password == "disposable-passphrase" and raw in (ciphertext(1), ciphertext(2), ciphertext(3))
        return 0 if valid else 1, "do not export backend output"

    def baseline_report(self):
        report = create_baseline({"files": [self.a, self.b], "password": "disposable-passphrase"}, self.backend)
        export_report(self.baseline, report, "json")
        return report

    def audit(self, password="disposable-passphrase"):
        return check_recovery({"baseline": self.baseline, "directory": self.backup, "password": password}, self.backend)

    def copy_valid(self):
        for path in (self.a, self.b):
            (self.backup / path.name).write_bytes(path.read_bytes())

    def test_baseline_and_recovery_exact_bytes_no_passphrase_or_staging_leak(self):
        report = self.baseline_report()
        self.assertEqual(len(report.rows), 2)
        self.assertEqual(report.rows[0]["sha256"], hashlib.sha256(self.a.read_bytes()).hexdigest())
        self.assertNotIn("disposable-passphrase", self.baseline.read_text())
        self.assertNotIn(str(self.root), self.baseline.read_text())
        self.assertNotIn("do not export", self.baseline.read_text())
        self.copy_valid()
        verified = self.audit()
        self.assertTrue(verified.metadata["ready"])
        self.assertEqual(verified.metrics["Matched and authenticated"], 2)
        self.assertEqual(verified.metadata["baseline_sha256"], hashlib.sha256(self.baseline.read_bytes()).hexdigest())
        self.assertTrue(all(r["authentication"] == "Authenticated" for r in verified.rows))
        for call in self.backend.call_args_list:
            path = Path(call.args[1])
            self.assertNotIn(path, [self.a, self.b, self.backup / self.a.name, self.backup / self.b.name])
            self.assertFalse(path.exists())
        self.assertEqual(sorted(p.name for p in self.backup.iterdir()), ["alpha.vault", "beta.vault"])

    def test_distinguishes_modified_missing_unexpected_and_wrong_passphrase(self):
        self.baseline_report()
        self.copy_valid()
        (self.backup / self.a.name).write_bytes(ciphertext(3))
        (self.backup / self.b.name).unlink()
        (self.backup / "unknown.txt").write_text("never open this")
        self.backend.reset_mock()
        result = self.audit()
        self.assertFalse(result.metadata["ready"])
        self.assertEqual({r["file"]:r["integrity"] for r in result.rows},
                         {"alpha.vault": "Modified", "beta.vault": "Missing", "unknown.txt": "Unexpected"})
        self.assertEqual(result.rows[0]["authentication"], "Authenticated")
        self.assertEqual(self.backend.call_count, 1)
        self.copy_valid()
        (self.backup / "unknown.txt").unlink()
        result = self.audit("wrong")
        self.assertFalse(result.metadata["ready"])
        self.assertTrue(all(r["integrity"] == "Match" and r["authentication"] == "Not authenticated" for r in result.rows))

    def test_no_partial_baseline_wrong_password_collisions_and_invalid_names(self):
        with self.assertRaisesRegex(ValueError, "must authenticate"):
            create_baseline({"files": [self.a, self.b], "password": "wrong"}, self.backend)
        self.assertFalse(self.baseline.exists())
        other = self.backup / "ALPHA.vault"; other.write_bytes(ciphertext(1))
        self.backend.reset_mock()
        with self.assertRaisesRegex(ValueError, "collide"):
            create_baseline({"files": [self.a, other], "password": "disposable-passphrase"}, self.backend)
        self.backend.assert_not_called()
        for name in ("../escape", "C:\\secret", "a/b", "NUL.txt", "COM¹", "a.", "a\x00b", "a\u202eb"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                name_key(name)
        self.assertEqual(name_key("É.vault"), name_key("e\u0301.VAULT"))

    def test_strict_manifest_validation_before_opening_candidates(self):
        self.baseline_report()
        original = json.loads(self.baseline.read_text())
        bads = []
        for field, value in (("file", "../outside.vault"), ("bytes", True), ("sha256", "0"*63), ("status", "Not authenticated")):
            item = copy.deepcopy(original); item["rows"][0][field] = value; bads.append(json.dumps(item))
        item = copy.deepcopy(original); item["rows"][1]["file"] = "ALPHA.vault"; bads.append(json.dumps(item))
        item = copy.deepcopy(original); item["metrics"]["Vaults"] = 1; bads.append(json.dumps(item))
        item = copy.deepcopy(original); item["chart"]["Authenticated"] = True; bads.append(json.dumps(item))
        bads.append(self.baseline.read_text().replace('"schema": "clutch-report/v1"', '"schema": "clutch-report/v1", "schema": "clutch-report/v1"'))
        self.backend.reset_mock()
        for bad in bads:
            self.baseline.write_text(bad)
            with self.assertRaises(ValueError): self.audit()
        self.backend.assert_not_called()

    def test_link_rejection_and_directory_bounds(self):
        self.baseline_report()
        try:
            (self.backup / self.a.name).symlink_to(self.a)
        except (OSError, NotImplementedError):
            self.skipTest("Symlinks not available on this platform")
        self.backend.reset_mock()
        result = self.audit()
        self.assertEqual(result.rows[0]["integrity"], "Unreadable or invalid")
        self.backend.assert_not_called()
        for i in range(201):
            (self.backup / f"extra-{i}").touch()
        with self.assertRaisesRegex(ValueError, "200 direct entries"):
            self.audit()

    def test_name_mismatch_not_opened_and_malformed_ciphertext(self):
        self.baseline_report()
        (self.backup / "ALPHA.vault").write_bytes(ciphertext(1))
        (self.backup / self.b.name).write_bytes(b"not a vault")
        self.backend.reset_mock()
        result = self.audit()
        self.assertEqual([r["integrity"] for r in result.rows], ["Name mismatch", "Unreadable or invalid"])
        self.assertFalse(result.metadata["ready"])
        self.backend.assert_not_called()

    def test_baseline_and_directory_size_limits_without_authentication(self):
        self.baseline_report()
        for i in range(201):
            (self.backup / f"extra-{i}").touch()
        self.backend.reset_mock()
        with self.assertRaisesRegex(ValueError, "200 direct entries"):
            self.audit()
        self.baseline.write_bytes(b" "* (1024*1024+1))
        with self.assertRaises(ValueError):
            self.audit()
        self.backend.assert_not_called()

    def test_directory_entry_change_prevents_passing(self):
        self.baseline_report();self.copy_valid()
        def verify(*args):
            (self.backup / "concurrent.txt").touch()
            return self.verify(*args)
        self.backend.side_effect = verify
        result = self.audit()
        self.assertFalse(result.metadata["ready"])
        self.assertTrue(result.metadata["directory_changed"])

    def test_private_stage_mutation_prevents_backup_publication(self):
        target = self.backup / self.a.name
        def tamper(action, source, destination, password, confirmation):
            Path(source).write_bytes(ciphertext(3))
            return 0, ""
        with self.assertRaisesRegex(ValueError, "changed"):
            publish_backup(self.a, target, tamper, "disposable-passphrase")
        self.assertFalse(target.exists())
        self.assertTrue(self.a.exists())
        self.assertEqual(list(self.backup.iterdir()), [])

    def test_no_clobber_if_destination_appears_during_authentication(self):
        target = self.backup / self.a.name
        def create_destination(*args):
            target.write_bytes(b"existing file")
            return self.verify(*args)
        with self.assertRaises(FileExistsError):
            publish_backup(self.a, target, create_destination, "disposable-passphrase")
        self.assertEqual(target.read_bytes(), b"existing file")
        self.assertEqual(list(self.backup.iterdir()), [target])

    def test_snapshot_authentication_remains_bound_to_captured_bytes(self):
        def replace_source(*args):
            self.a.write_bytes(ciphertext(3))
            return self.verify(*args)
        op = next(op for op in operations(replace_source) if op.name == "Authenticate vaults")
        result = op.run({"files": [self.a], "password": "disposable-passphrase"})
        self.assertEqual(result.rows[0]["sha256"], hashlib.sha256(ciphertext(1)).hexdigest())
        self.assertNotEqual(result.rows[0]["sha256"], fingerprint(self.a)[1])

    def test_ambiguous_names_on_case_sensitive_filesystem(self):
        self.baseline_report();self.copy_valid()
        alias = self.backup / "ALPHA.vault"
        if alias.exists():
            self.skipTest("Case-insensitive filesystem")
        alias.write_bytes(ciphertext(1))
        self.backend.reset_mock()
        report = self.audit()
        self.assertEqual(report.rows[0]["integrity"], "Ambiguous name")
        self.assertFalse(report.metadata["ready"])
        self.assertEqual(self.backend.call_count, 1)


if __name__ == "__main__":
    unittest.main()
