import tempfile
import unittest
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
            code, err = desktop.execute("decrypt", str(encrypted), str(restored), "wrong phrase")
            self.assertNotEqual(code, 0)
            self.assertFalse(restored.exists())
            code, err = desktop.execute("decrypt", str(encrypted), str(restored), phrase)
            self.assertEqual(code, 0, err)
            self.assertEqual(restored.read_bytes(), original.read_bytes())

    def test_rejects_mismatch_before_backend(self):
        with self.assertRaises(ValueError):
            desktop.execute("encrypt", "source", "destination", "first", "second")
