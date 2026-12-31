#!/usr/bin/env python3
"""Generate only synthetic, non-sensitive fixtures for on-device validation."""
import hashlib
import json
import pathlib
import os
import shutil
import subprocess
import sys
import zipfile

root = pathlib.Path(sys.argv[1])
root.mkdir(exist_ok=False)
source = root / "logical-source"
source.mkdir()
(source / "hello.txt").write_bytes(b"NetShield synthetic fixture\n")
(source / "empty.bin").write_bytes(b"")
(source / "manifest.json").write_bytes(b"ordinary source file\n")
(source / "nested").mkdir()
(source / "nested" / "sample.bin").write_bytes(bytes(range(256)) * 16)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def file_sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(65536), b''):
            digest.update(chunk)
    return digest.hexdigest()

payload = b"NetShield synthetic fixture\n"
manifest = {
    "schema": "netshield-logical-acquisition/1.0",
    "caseCode": "LAB-TEST-001",
    "fileCount": 1,
    "acquisitionComplete": True,
    "warnings": [],
    "files": [{"path": "hello.txt", "sizeBytes": len(payload), "sha256": sha(payload)}],
}
for name, data in [("valid.zip", payload), ("tampered.zip", b"X" + payload[1:])]:
    with zipfile.ZipFile(root / name, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("hello.txt", data)
        archive.writestr("manifest.json", json.dumps(manifest))

# CI requires both formatters; local runs may report unavailable tools. Never mount a volume.
status = []
for name, size, command in [
    ("reference-ext4.img", 16 * 1024 * 1024, ["mkfs.ext4", "-F", "-L", "NS_EXT4"]),
    ("reference-f2fs.img", 128 * 1024 * 1024, ["mkfs.f2fs", "-f", "-l", "NS_F2FS"]),
]:
    tool = shutil.which(command[0])
    if not tool:
        if os.environ.get("CI") == "true":
            raise RuntimeError(f"Required formatter missing: {command[0]}")
        status.append(f"{name}: formatter unavailable; manual reference image required")
        continue
    path = root / name
    with path.open("xb") as f:
        f.truncate(size)
    result = subprocess.run([tool, *command[1:], str(path)], capture_output=True, text=True)
    if result.returncode:
        path.unlink()
        if os.environ.get("CI") == "true":
            raise RuntimeError(f"Fixture formatter failed: {command[0]}: {result.stderr}")
        status.append(f"{name}: formatter failed; manual reference image required")
    else:
        status.append(f"{name}: generated, not yet tested on Android")
(root / "fixture-status.txt").write_text("\n".join(status) + "\n", encoding="utf-8")
(root / "SHA256SUMS.txt").write_text("".join(
    f"{file_sha(p)}  {p.relative_to(root).as_posix()}\n"
    for p in sorted(root.rglob("*")) if p.is_file() and p.name != "SHA256SUMS.txt"
), encoding="utf-8")
