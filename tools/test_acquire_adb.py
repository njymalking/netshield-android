import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess
import zipfile
from acquire_adb import acquire, scope, UsbAdb
from verify_acquisition import verify

ROOT = "/storage/emulated/0/Documents"
PATH = ROOT + "/test.txt"

class Session:
    serial = "LAB"
    def __init__(self, changed=False, payload=b"abc"):
        self.changed, self.payload, self.copied = changed, payload, False
    def check(self):
        pass
    def stat(self, root, path):
        return (3, 2 if self.changed and self.copied else 1, 42)
    def digest(self, root, path):
        return hashlib.sha256(b"abc").hexdigest()
    def copy(self, root, path, size, output):
        self.copied = True
        output.write(self.payload)

class AdbTests(unittest.TestCase):
    def test_scope(self):
        scope(ROOT, PATH)
        for root, path in [(ROOT, ROOT+"2/test"), (ROOT, ROOT+"/../secret"),
                           ("/data/local", "/data/local/test"), (ROOT, ROOT+"/a\\b")]:
            with self.assertRaises(ValueError):
                scope(root, path)
    def test_verified_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/"e.zip"
            r=acquire(Session(),ROOT,PATH,dest,"LAB","recorded",existing_authorization=True,live_risk=True)
            self.assertEqual(r,verify(dest))
            with zipfile.ZipFile(dest) as z:
                self.assertEqual(z.read("evidence.bin"),b"abc")
                meta=json.loads(z.read("acquisition.json"))
                self.assertEqual(meta["method"],"ADB_USB_LOGICAL")
                self.assertEqual(meta["canonicalPath"],PATH)
            original=dest.read_bytes()
            with self.assertRaises(ValueError):
                acquire(Session(),ROOT,PATH,dest,"LAB","recorded",existing_authorization=True,live_risk=True)
            self.assertEqual(original,dest.read_bytes())
    def test_rejections_leave_no_archive(self):
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/"e.zip"
            for session in [Session(changed=True),Session(payload=b"xyz"),Session(payload=b"ab"),Session(payload=b"abcd")]:
                with self.assertRaises(ValueError):
                    acquire(session,ROOT,PATH,dest,"LAB","recorded",existing_authorization=True,live_risk=True)
                self.assertFalse(dest.exists())
            with self.assertRaises(ValueError):
                acquire(Session(),ROOT,PATH,dest,"LAB","recorded")
            self.assertEqual(list(Path(d).iterdir()),[])
    def test_usb_identity_and_fixed_command(self):
        rows=b"List of devices attached\nLAB device usb:1-1 transport_id:8\n"
        with patch("acquire_adb.subprocess.run") as run:
            run.return_value=subprocess.CompletedProcess([],0,stdout=rows)
            adb=UsbAdb("LAB")
            run.side_effect=[subprocess.CompletedProcess([],0,stdout=rows),
                             subprocess.CompletedProcess([],0,stdout=b"3 1 42\n"),
                             subprocess.CompletedProcess([],0,stdout=rows)]
            self.assertEqual(adb.stat(ROOT,ROOT+"/a'b.txt"),(3,1,42))
            args=run.call_args_list[-2].args[0]
            self.assertEqual(args[:4],["adb","-t","8","exec-out"])
            self.assertIn("realpath",args[4])
            self.assertIn("stat -c",args[4])
            run.side_effect=None
            run.return_value=subprocess.CompletedProcess([],0,stdout=b"LAB unauthorized usb:1-1 transport_id:8\n")
            with self.assertRaises(ValueError):
                adb.check()

if __name__ == "__main__":
    unittest.main()
