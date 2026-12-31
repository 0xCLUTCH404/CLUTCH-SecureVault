import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
import desktop

class DesktopTests(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original, encrypted, restored = [root / n for n in ("original.txt", "sealed.vault", "restored.txt")]
            original.write_bytes(b"synthetic test")
            phrase = "sample test phrase"
            code, err = desktop.execute("encrypt", str(original), str(encrypted), phrase, phrase)
            self.assertEqual(code, 0, err)
            code, err = desktop.execute("verify", str(encrypted), "", phrase)
            self.assertEqual(code, 0, err)
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["original.txt", "sealed.vault"])
            code, err = desktop.execute("verify", str(encrypted), "", "wrong phrase")
            self.assertNotEqual(code, 0)
            code, err = desktop.execute("decrypt", str(encrypted), str(restored), "wrong phrase")
            self.assertNotEqual(code, 0)
            self.assertFalse(restored.exists())
            code, err = desktop.execute("decrypt", str(encrypted), str(restored), phrase)
            self.assertEqual(code, 0, err)
            self.assertEqual(restored.read_bytes(), original.read_bytes())

    def test_rejects_mismatch_before_backend(self):
        with self.assertRaises(ValueError):
            desktop.execute("encrypt", "source", "destination", "first", "second")

    def test_verify_omits_destination_and_passphrase_from_argv(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, backend = root / "source.vault", root / "backend"
            source.write_bytes(b"fixture")
            backend.write_bytes(b"fixture")
            with patch.object(desktop, "backend_path", return_value=backend), patch.object(desktop.subprocess, "run") as run:
                run.return_value.returncode = 0
                run.return_value.stderr = b""
                self.assertEqual(desktop.execute("verify", str(source), "ignored", "synthetic phrase"), (0, ""))
                self.assertEqual(run.call_args.args[0], [str(backend), "--passphrase-stdin", "verify", str(source)])
                self.assertNotIn("synthetic phrase", " ".join(run.call_args.args[0]))
