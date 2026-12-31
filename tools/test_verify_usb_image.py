import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from verify_usb_image import verify

class UsbExportTests(unittest.TestCase):
    def fixture(self,root):
        data=b"a"*512+b"b"*512
        sha=hashlib.sha256(data).hexdigest()
        m={"schema":"netshield-segmented-image/1","sessionId":"lab","size":1024,"sha256":sha,
           "captureScope":"RANGE","startLba":3,"sourceCapacityBytes":4096,
           "originalManifest":{"schema":"netshield-usb-lab/3","sessionId":"lab","state":"COMPLETED_VERIFIED",
             "expectedBytes":1024,"bytesWritten":1024,"bytesVerified":1024,"writtenSha256":sha,"verifiedSha256":sha,
             "blockSize":512,"blockCount":8,"capturedBlockCount":2,"startLba":3,"captureScope":"RANGE",
             "sourceCapacityBytes":4096,"imageFile":"range.img"},"segments":[]}
        for i in range(2):
            part=data[i*512:(i+1)*512]
            name=f"range.img.{i+1:04d}"
            (root/name).write_bytes(part)
            m["segments"].append({"name":name,"offset":i*512,"size":512,"sha256":hashlib.sha256(part).hexdigest()})
        (root/"export-manifest.json").write_text(json.dumps(m))
        return m
    def test_range_and_integrity(self):
        with tempfile.TemporaryDirectory() as d, patch("verify_usb_image.PART",512):
            root=Path(d); m=self.fixture(root)
            self.assertEqual(verify(root,m["sha256"])["startLba"],3)
            with self.assertRaises(ValueError): verify(root,"0"*64)
            (root/"range.img.0002").write_bytes(b"x"*512)
            with self.assertRaises(ValueError): verify(root)
    def test_scope_and_names_rejected(self):
        with tempfile.TemporaryDirectory() as d, patch("verify_usb_image.PART",512):
            root=Path(d); m=self.fixture(root)
            m["startLba"]=7
            (root/"export-manifest.json").write_text(json.dumps(m))
            with self.assertRaises(ValueError): verify(root)
            m=self.fixture(root); m["segments"][0]["name"]="../range.img.0001"
            (root/"export-manifest.json").write_text(json.dumps(m))
            with self.assertRaises(ValueError): verify(root)
            self.fixture(root); (root/"extra").write_text("unexpected")
            with self.assertRaises(ValueError): verify(root)
if __name__=="__main__":
    unittest.main()
