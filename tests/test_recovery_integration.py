"""Integration with the actual locked Rust engine; CI builds it before running this file."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

from recovery import create_baseline, check_recovery
from studio_common import export_report
from vault_files import publish_backup

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "target" / "release" / ("clutch-securevault.exe" if os.name == "nt" else "clutch-securevault")
PASSWORD = "fixture passphrase"


def backend(action, source, destination, password, confirmation=""):
    command = [str(BINARY), "--passphrase-stdin", action, str(source)]
    if action != "verify":
        command.append(str(destination))
    payload = (password + "\n" + (confirmation + "\n" if action == "encrypt" else "")).encode("utf-8")
    result = subprocess.run(command, input=payload, capture_output=True, timeout=90, check=False)
    return result.returncode, result.stderr.decode("utf-8", errors="replace")


class RealRecoveryTests(unittest.TestCase):
    def test_real_engine_fixture_backup_recovery_tampering_and_restore(self):
        self.assertTrue(BINARY.is_file(), "Build the locked release backend before integration tests.")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "plain.txt"; original.write_bytes(b"synthetic recovery integration\x00")
            encrypted = root / "generated.vault"
            self.assertEqual(backend("encrypt", original, encrypted, PASSWORD, PASSWORD)[0], 0)
            fixture = ROOT / "tests" / "fixtures" / "v1.vault"
            folder = root / "backups"; folder.mkdir()
            for source in (encrypted, fixture):
                size, _ = publish_backup(source, folder / source.name, backend, PASSWORD)
                self.assertEqual(size, source.stat().st_size)
                self.assertEqual((folder / source.name).read_bytes(), source.read_bytes())
            baseline = root / "baseline.json"
            export_report(baseline, create_baseline({"files": [encrypted, fixture], "password": PASSWORD}, backend), "json")
            args = {"baseline": baseline, "directory": folder, "password": PASSWORD}
            report = check_recovery(args, backend)
            self.assertTrue(report.metadata["ready"])
            self.assertEqual(report.metrics["Matched and authenticated"], 2)

            # A matching ciphertext fingerprint does not establish passphrase authentication.
            wrong = check_recovery(dict(args, password="wrong disposable password"), backend)
            self.assertFalse(wrong.metadata["ready"])
            self.assertTrue(all(r["integrity"] == "Match" and r["authentication"] == "Not authenticated" for r in wrong.rows))

            # A tag change is caught by both the baseline fingerprint and the actual AEAD engine.
            target = folder / encrypted.name
            before = target.read_bytes()
            target.write_bytes(before[:-1] + bytes([before[-1] ^ 1]))
            damaged = check_recovery(args, backend)
            self.assertFalse(damaged.metadata["ready"])
            row = next(r for r in damaged.rows if r["file"] == encrypted.name)
            self.assertEqual((row["integrity"], row["authentication"]), ("Modified", "Not authenticated"))
            self.assertEqual(encrypted.read_bytes(), before)

            # Explicit restore to a new path only, using the original authenticated fixture.
            restored = root / "restored.txt"
            self.assertEqual(backend("decrypt", folder / fixture.name, restored, PASSWORD)[0], 0)
            self.assertEqual(restored.read_bytes(), b"SecureVault v1 interoperability fixture\n")
            self.assertEqual(sorted(p.name for p in folder.iterdir()), ["generated.vault", "v1.vault"])


if __name__ == "__main__":
    unittest.main()
