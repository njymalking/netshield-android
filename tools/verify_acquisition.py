"""Verify a NetShield acquisition ZIP without extracting any member."""
import argparse
import hashlib
import json
import re
import zipfile

NAMES = {"evidence.bin", "acquisition.json", "SHA256SUMS.txt"}

def verify(path, max_bytes=128 * 1024**3, trusted_sha256=None, trusted_image_sha256=None):
    if trusted_sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", trusted_sha256):
        raise ValueError("Invalid trusted evidence digest")
    if trusted_image_sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", trusted_image_sha256):
        raise ValueError("Invalid trusted image digest")
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if len(entries) != 3 or {e.filename for e in entries} != NAMES:
            raise ValueError("Unexpected or duplicate archive members")
        def small(name, limit):
            if archive.getinfo(name).file_size > limit:
                raise ValueError("Oversized metadata")
            with archive.open(name) as stream:
                data = stream.read(limit + 1)
            if len(data) > limit:
                raise ValueError("Oversized metadata")
            return data
        metadata = small("acquisition.json", 1024**2)
        manifest = small("SHA256SUMS.txt", 1024).decode("ascii")
        expected = {}
        for line in manifest.splitlines():
            match = re.fullmatch(r"([0-9a-f]{64})  (evidence\.bin|acquisition\.json)", line)
            if not match or match[2] in expected:
                raise ValueError("Invalid manifest")
            expected[match[2]] = match[1]
        if set(expected) != NAMES - {"SHA256SUMS.txt"}:
            raise ValueError("Incomplete manifest")
        if hashlib.sha256(metadata).hexdigest() != expected["acquisition.json"]:
            raise ValueError("Metadata digest mismatch")
        def unique_keys(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("Duplicate metadata key")
                result[key] = value
            return result
        record = json.loads(metadata, object_pairs_hook=unique_keys)
        if not isinstance(record, dict):
            raise ValueError("Metadata object required")
        if record.get("method") == "ADB_USB_LOGICAL":
            if record.get("sourceSha256Before") != record.get("sha256") or record.get("sourceSha256After") != record.get("sha256"):
                raise ValueError("ADB source digest mismatch")
        if record.get("method") == "ADB_USB_RAW_CONDITIONAL":
            sector, capacity, length = (record.get(k) for k in ("sectorBytes", "sourceCapacityBytes", "bytes"))
            if (type(sector) is not int or sector not in (512,4096)
                    or type(capacity) is not int or type(length) is not int
                    or not 0 < length <= min(capacity,512*1024**2)
                    or capacity % sector or length % sector
                    or type(record.get("startLba")) is not int or record["startLba"] != 0
                    or type(record.get("capturedBlocks")) is not int or record["capturedBlocks"] != length//sector
                    or record.get("sourceReportedReadOnly") is not True
                    or record.get("partitionAlias") != "/dev/block/by-name/userdata"
                    or record.get("captureScope") != ("FULL_PARTITION" if length==capacity else "PREFIX")
                    or record.get("sourceSha256First") != record.get("sha256")
                    or record.get("sourceSha256Second") != record.get("sha256")):
                raise ValueError("Raw acquisition scope or digest mismatch")
        if trusted_image_sha256 is not None:
            if record.get("method") not in ("EXT_IMAGE_DERIVED_FILE", "EXT_IMAGE_DELETED_CANDIDATE", "F2FS_IMAGE_DIRECT_CANDIDATE") or record.get("imageSha256") != trusted_image_sha256:
                raise ValueError("Trusted source image digest mismatch")
        size = record["bytes"]
        if type(size) is not int or not 0 < size <= max_bytes:
            raise ValueError("Unsupported evidence size")
        if archive.getinfo("evidence.bin").file_size != size:
            raise ValueError("Evidence size mismatch")
        digest = hashlib.sha256()
        count = 0
        with archive.open("evidence.bin") as stream:
            while chunk := stream.read(65536):
                count += len(chunk)
                if count > size:
                    raise ValueError("Evidence exceeds declared size")
                digest.update(chunk)
        actual = digest.hexdigest()
        if count != size or actual != expected["evidence.bin"] or actual != record["sha256"]:
            raise ValueError("Evidence integrity mismatch")
        if trusted_sha256 is not None and actual != trusted_sha256:
            raise ValueError("Trusted evidence digest mismatch")
        return {"bytes": count, "sha256": actual, "status": "consistent",
                "limitation": "Unsigned manifest; consistency is not authenticity"}

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("--trusted-sha256", help="Independently recorded evidence SHA-256")
    parser.add_argument("--trusted-image-sha256", help="Independently recorded source image SHA-256 for derived evidence")
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.archive, trusted_sha256=args.trusted_sha256, trusted_image_sha256=args.trusted_image_sha256), indent=2))
    except (ValueError, KeyError, TypeError, OSError, zipfile.BadZipFile, RuntimeError) as exc:
        parser.exit(1, f"Verification failed: {exc}\n")
