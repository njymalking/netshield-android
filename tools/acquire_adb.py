"""Acquire one explicitly approved shared-storage file via an already authorized USB ADB device."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import zipfile
from verify_acquisition import verify

MAX_BYTES = 512 * 1024 * 1024

def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def scope(root, path):
    for value in (root, path):
        if not value.startswith("/") or len(value) > 4096 or any(
            not part or part in (".", "..") or any(ord(c) < 32 or ord(c) == 127 or c == "\\" for c in part)
            for part in value[1:].split("/")
        ):
            raise ValueError("Invalid absolute path")
    if not root.startswith("/storage/emulated/0/") or not path.startswith(root + "/"):
        raise ValueError("File outside approved shared-storage subdirectory")

class UsbAdb:
    def __init__(self, serial, adb="adb", timeout=120):
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", serial):
            raise ValueError("Explicit USB serial required")
        self.serial, self.adb, self.timeout = serial, adb, timeout
        self.transport = self._transport()
    def _run(self, args, **kwargs):
        return subprocess.run([self.adb, *args], check=True, timeout=self.timeout,
                              stderr=subprocess.PIPE, **kwargs)
    def _transport(self):
        rows = self._run(["devices", "-l"], stdout=subprocess.PIPE).stdout.decode("utf-8").splitlines()
        matches = []
        for row in rows:
            parts = row.split()
            if len(parts) >= 2 and parts[0] == self.serial and parts[1] == "device":
                ids = [x.removeprefix("transport_id:") for x in parts[2:] if x.startswith("transport_id:")]
                if len(ids) == 1 and ids[0].isdigit() and any(x.startswith("usb:") for x in parts[2:]):
                    matches.append(ids[0])
        if len(matches) != 1:
            raise ValueError("A unique already authorized USB ADB transport is required")
        return matches[0]
    def check(self):
        if self._transport() != self.transport:
            raise ValueError("USB ADB transport changed")
    def _remote(self, root, path, operation, **kwargs):
        scope(root, path)
        self.check()
        # Fixed commands only; both paths are shell-quoted and must resolve exactly.
        prefix = ("set -eu; r=" + shlex.quote(root) + "; p=" + shlex.quote(path)
                  + '; [ "$(realpath "$r")" = "$r" ]; [ "$(realpath "$p")" = "$p" ]; '
                  + '[ -d "$r" ] && [ -f "$p" ]; ')
        command = "sh -c " + shlex.quote(prefix + operation)
        result = self._run(["-t", self.transport, "exec-out", command], **kwargs)
        self.check()
        return result
    def stat(self, root, path):
        result = self._remote(root, path, 'stat -c "%s %Y %i" "$p"', stdout=subprocess.PIPE)
        fields = result.stdout.decode("ascii").strip().split()
        if len(fields) != 3 or not all(re.fullmatch(r"[0-9]+", x) for x in fields):
            raise ValueError("Unexpected remote stat response")
        return tuple(map(int, fields))
    def digest(self, root, path):
        result = self._remote(root, path, 'sha256sum < "$p"', stdout=subprocess.PIPE)
        value = result.stdout.decode("ascii").strip().split()
        if len(value) != 2 or not re.fullmatch(r"[a-f0-9]{64}", value[0]) or value[1] != "-":
            raise ValueError("Unexpected remote digest response")
        return value[0]
    def copy(self, root, path, size, output):
        if not 0 < size <= MAX_BYTES:
            raise ValueError("Unsupported size")
        # Bound remote output to one extra byte, even if source grows.
        self._remote(root, path, 'head -c ' + str(size + 1) + ' "$p"', stdout=output)

def acquire(session, root, path, destination, authorization, state, *,
            existing_authorization=False, live_risk=False):
    if not existing_authorization or not live_risk or not authorization.strip() or not state.strip():
        raise ValueError("Authorization, source state and live-risk acknowledgement required")
    if len(authorization) > 512 or len(state) > 4096:
        raise ValueError("Metadata too long")
    scope(root, path)
    dest = Path(destination)
    if dest.exists() or dest.is_symlink() or not dest.parent.is_dir():
        raise ValueError("Choose a new local destination ZIP")
    started = now()
    session.check()
    before = session.stat(root, path)
    size = before[0]
    if not 0 < size <= MAX_BYTES:
        raise ValueError("File must be nonempty and at most 512 MiB")
    if shutil.disk_usage(dest.parent).free < 2 * size + 1024 * 1024:
        raise ValueError("Insufficient local destination space")
    prehash = session.digest(root, path)
    with tempfile.TemporaryDirectory(prefix=".netshield-adb-", dir=dest.parent) as directory:
        payload = Path(directory) / "evidence.bin"
        with payload.open("xb") as output:
            session.copy(root, path, size, output)
            output.flush()
            os.fsync(output.fileno())
        if payload.stat().st_size != size:
            raise ValueError("Incomplete or oversized remote read")
        with payload.open("rb") as source:
            actual = hashlib.file_digest(source, "sha256").hexdigest()
        if session.stat(root, path) != before or session.digest(root, path) != prehash or actual != prehash:
            raise ValueError("Source changed or digest mismatch")
        session.check()
        if session.stat(root, path) != before:
            raise ValueError("Source metadata changed")
        metadata = json.dumps({
            "schema": "netshield-adb-acquisition/v1", "method": "ADB_USB_LOGICAL",
            "originalName": path.rsplit("/", 1)[-1], "source": session.serial,
            "approvedRoot": root, "canonicalPath": path, "authorizationReference": authorization,
            "initialState": state, "modifiedEpoch": before[1], "remoteInode": before[2],
            "bytes": size, "sha256": actual, "sourceSha256Before": prehash,
            "sourceSha256After": prehash, "startedAtUtc": started, "endedAtUtc": now(),
            "limitation": "Live USB ADB source; canonical checks and repeat hashes are not an atomic snapshot or hardware write blocker; shared storage only; unsigned archive"
        }, ensure_ascii=False, indent=2).encode("utf-8")
        manifest = (f"{actual}  evidence.bin\n{hashlib.sha256(metadata).hexdigest()}  acquisition.json\n").encode("ascii")
        stage = Path(directory) / "bundle.zip"
        with zipfile.ZipFile(stage, "x", compression=zipfile.ZIP_STORED) as archive:
            archive.write(payload, "evidence.bin")
            archive.writestr("acquisition.json", metadata)
            archive.writestr("SHA256SUMS.txt", manifest)
        verify(stage, max_bytes=MAX_BYTES, trusted_sha256=prehash)
        created = False
        try:
            with dest.open("xb") as out:
                created = True
                with stage.open("rb") as inp:
                    shutil.copyfileobj(inp, out, length=65536)
                out.flush()
                os.fsync(out.fileno())
            result = verify(dest, max_bytes=MAX_BYTES, trusted_sha256=prehash)
        except BaseException:
            if created:
                dest.unlink(missing_ok=True)
            raise
        return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--approved-root", required=True)
    parser.add_argument("--file", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--authorization", required=True)
    parser.add_argument("--initial-state", required=True)
    parser.add_argument("--existing-authorization", action="store_true")
    parser.add_argument("--acknowledge-live-risk", action="store_true")
    args = parser.parse_args()
    try:
        if not args.existing_authorization or not args.acknowledge_live_risk:
            raise ValueError("Both explicit acknowledgements are required")
        scope(args.approved_root, args.file)
        session = UsbAdb(args.serial)
        result = acquire(session, args.approved_root, args.file, args.output,
                         args.authorization, args.initial_state,
                         existing_authorization=True, live_risk=True)
        print(json.dumps(result, indent=2))
    except (ValueError, OSError, subprocess.SubprocessError, RuntimeError) as exc:
        parser.exit(1, f"Acquisition refused or failed: {exc}\n")

if __name__ == "__main__":
    main()
