"""Native Windows lock/no-follow regression; skipped outside Windows."""
import os
from pathlib import Path
import tempfile
import unittest

@unittest.skipUnless(os.name=="nt", "Windows native handle required")
class WindowsFileTests(unittest.TestCase):
    def test_read_handle_blocks_concurrent_write_and_delete(self):
        from windows_file import open_readonly
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"sample"
            p.write_bytes(b"synthetic fixture")
            with os.fdopen(open_readonly(p),"rb") as stream:
                self.assertEqual(stream.read(),b"synthetic fixture")
                with self.assertRaises(OSError):
                    with p.open("wb"):
                        pass
                with self.assertRaises(OSError):
                    p.unlink()
            self.assertEqual(p.read_bytes(),b"synthetic fixture")
            p.unlink()
    def test_reject_leaf_symlink(self):
        from windows_file import open_readonly
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);target=root/"target";target.write_bytes(b"fixture")
            link=root/"link"
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest("Symlink creation not permitted")
            with self.assertRaises((ValueError,OSError)):
                open_readonly(link)
