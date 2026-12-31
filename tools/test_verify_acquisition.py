import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from verify_acquisition import verify

class ArchiveTests(unittest.TestCase):
    def test_valid_and_tampered(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.zip"
            evidence = b"abc"
            sha = hashlib.sha256(evidence).hexdigest()
            metadata = json.dumps({"bytes": 3, "sha256": sha}).encode()
            manifest = f"{sha}  evidence.bin\n{hashlib.sha256(metadata).hexdigest()}  acquisition.json\n"
            for payload, extra in [(evidence, False), (b"xyz", False), (evidence, True)]:
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr("evidence.bin", payload)
                    archive.writestr("acquisition.json", metadata)
                    archive.writestr("SHA256SUMS.txt", manifest)
                    if extra:
                        archive.writestr("../unexpected", b"x")
                if payload == evidence and not extra:
                    self.assertEqual(verify(path)["sha256"], sha)
                    self.assertEqual(verify(path, trusted_sha256=sha)["sha256"], sha)
                    with self.assertRaises(ValueError):
                        verify(path, trusted_sha256="0" * 64)
                    with self.assertRaises(ValueError):
                        verify(path, max_bytes=2)
                else:
                    with self.assertRaises(ValueError):
                        verify(path)

    def test_duplicate_keys_and_adb_source_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.zip"
            sha = hashlib.sha256(b"abc").hexdigest()
            for metadata in [
                ('{"bytes":3,"bytes":3,"sha256":"'+sha+'"}').encode(),
                json.dumps({"bytes":3,"sha256":sha,"method":"ADB_USB_LOGICAL"}).encode()
            ]:
                manifest = f"{sha}  evidence.bin\n{hashlib.sha256(metadata).hexdigest()}  acquisition.json\n"
                with zipfile.ZipFile(path,"w") as archive:
                    archive.writestr("evidence.bin",b"abc")
                    archive.writestr("acquisition.json",metadata)
                    archive.writestr("SHA256SUMS.txt",manifest)
                with self.assertRaises(ValueError):
                    verify(path)

    def test_derived_source_reference(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "derived.zip"
            evidence = b"abc"
            sha = hashlib.sha256(evidence).hexdigest()
            image_sha = "a" * 64
            metadata = json.dumps({"bytes": 3, "sha256": sha, "method": "EXT_IMAGE_DERIVED_FILE", "imageSha256": image_sha}).encode()
            manifest = f"{sha}  evidence.bin\n{hashlib.sha256(metadata).hexdigest()}  acquisition.json\n"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("evidence.bin", evidence)
                archive.writestr("acquisition.json", metadata)
                archive.writestr("SHA256SUMS.txt", manifest)
            self.assertEqual(verify(path, trusted_image_sha256=image_sha)["sha256"], sha)
            with self.assertRaises(ValueError):
                verify(path, trusted_image_sha256="b" * 64)

if __name__ == "__main__":
    unittest.main()
