from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
from studio_core import inventory,operations

class VaultStudioTests(unittest.TestCase):
    def test_inventory_and_verified_backup_uses_existing_engine(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);source=root/"demo.vault";source.write_bytes(b"CLUTCHSV\x01"+b"\0"*56);dest=root/"copy.vault"
            self.assertEqual(inventory(dict(files=[source])).metrics['Header recognized'],1)
            backend=Mock(return_value=(0,""));op=next(x for x in operations(backend) if x.name=="Verified encrypted backup")
            report=op.run(dict(source=source,destination=dest,password="dummy"));self.assertEqual(dest.read_bytes(),source.read_bytes());self.assertNotIn('dummy',str(report.as_dict()));self.assertEqual(backend.call_args.args[0],'verify')
            with self.assertRaises(ValueError):op.run(dict(source=source,destination=dest,password="dummy"))
    def test_failed_authentication_does_not_publish(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);source=root/"demo.vault";source.write_bytes(b"CLUTCHSV\x01"+b"\0"*56);dest=root/"copy.vault"
            backend=Mock(return_value=(1,"sensitive details"));op=next(x for x in operations(backend) if x.name=="Verified encrypted backup")
            with self.assertRaisesRegex(ValueError,"did not authenticate"):op.run(dict(source=source,destination=dest,password="dummy"))
            self.assertFalse(dest.exists());self.assertEqual(list(root.iterdir()),[source])
