"""Independently verify a NetShield exported USB image directory without writing any files."""
import argparse
import hashlib
import json
from pathlib import Path
import re

MAX_BYTES = 128 * 1024**3
PART = 1024**3
def integer(obj, key, low=0, high=MAX_BYTES):
    value = obj[key]
    if type(value) is not int or not low <= value <= high:
        raise ValueError("Invalid " + key)
    return value

def digest(value):
    if not isinstance(value,str) or not re.fullmatch(r"[0-9a-fA-F]{64}",value):
        raise ValueError("Invalid SHA-256")
    return value.lower()

def verify(directory, trusted_sha256=None, trusted_manifest_sha256=None):
    root=Path(directory)
    if not root.is_dir() or root.is_symlink():
        raise ValueError("Expected a real export directory")
    manifest=root/"export-manifest.json"
    if not manifest.is_file() or manifest.is_symlink() or not 0 < manifest.stat().st_size <= 1024**2:
        raise ValueError("Invalid export manifest")
    raw=manifest.read_bytes()
    if len(raw)>1024**2:
        raise ValueError("Manifest too large")
    manifest_hash=hashlib.sha256(raw).hexdigest()
    if trusted_manifest_sha256 is not None and manifest_hash!=digest(trusted_manifest_sha256):
        raise ValueError("Trusted export manifest digest mismatch")
    def unique(pairs):
        obj={}
        for key,value in pairs:
            if key in obj:
                raise ValueError("Duplicate JSON key")
            obj[key]=value
        return obj
    m=json.loads(raw,object_pairs_hook=unique)
    if m["schema"]!="netshield-segmented-image/1":
        raise ValueError("Unsupported export schema")
    size=integer(m,"size",1)
    sha=digest(m["sha256"])
    if trusted_sha256 is not None and sha!=digest(trusted_sha256):
        raise ValueError("Trusted image digest mismatch")
    original=m["originalManifest"]
    if original["schema"] not in ("netshield-usb-lab/1","netshield-usb-lab/2","netshield-usb-lab/3"):
        raise ValueError("Unsupported acquisition schema")
    if original["sessionId"]!=m["sessionId"] or original["state"]!="COMPLETED_VERIFIED":
        raise ValueError("Acquisition identity or status mismatch")
    if any(integer(original,k,1)!=size for k in ("expectedBytes","bytesWritten","bytesVerified")):
        raise ValueError("Acquisition size mismatch")
    if any(digest(original[k])!=sha for k in ("writtenSha256","verifiedSha256")):
        raise ValueError("Acquisition digest mismatch")
    scope=m["captureScope"]
    start=integer(m,"startLba")
    capacity=integer(m,"sourceCapacityBytes",1)
    if original["schema"]=="netshield-usb-lab/1":
        if (scope,start,capacity)!=("FULL",0,size):
            raise ValueError("Legacy scope mismatch")
    else:
        block=integer(original,"blockSize",512,4096)
        total=integer(original,"blockCount",1)
        blocks=integer(original,"capturedBlockCount",1)
        if block not in (512,4096) or total*block!=capacity or blocks*block!=size or start+blocks>total:
            raise ValueError("Invalid sector geometry")
        expected="FULL" if start==0 and blocks==total else "PREFIX" if start==0 else "RANGE"
        if scope!=expected or original["captureScope"]!=scope or integer(original,"startLba")!=start or integer(original,"sourceCapacityBytes",1)!=capacity:
            raise ValueError("Capture scope mismatch")
        if original["schema"].endswith("/2") and (start!=0 or (scope!="FULL" and size not in (64*1024**2,256*1024**2,512*1024**2))):
            raise ValueError("Invalid v2 range")
        if original["schema"].endswith("/3") and (scope=="FULL" or size>512*1024**2):
            raise ValueError("Invalid custom range")
    base="image.img" if scope=="FULL" else "range.img"
    if original["imageFile"]!=base:
        raise ValueError("Image filename mismatch")
    count=(size-1)//PART+1
    parts=m["segments"]
    if not isinstance(parts,list) or len(parts)!=count:
        raise ValueError("Segment count mismatch")
    expected_names={"export-manifest.json"}
    whole=hashlib.sha256()
    offset=0
    for i,p in enumerate(parts,1):
        name=base if count==1 else f"{base}.{i:04d}"
        length=min(PART,size-offset)
        if p["name"]!=name or integer(p,"offset")!=offset or integer(p,"size",1)!=length:
            raise ValueError("Segment order, name or size mismatch")
        expected_names.add(name)
        file=root/name
        if not file.is_file() or file.is_symlink() or file.stat().st_size!=length:
            raise ValueError("Missing or invalid segment")
        part_hash=hashlib.sha256()
        remaining=length
        with file.open("rb") as stream:
            while remaining:
                data=stream.read(min(65536,remaining))
                if not data:
                    raise ValueError("Truncated segment")
                remaining-=len(data)
                whole.update(data)
                part_hash.update(data)
            if stream.read(1):
                raise ValueError("Oversized segment")
        if part_hash.hexdigest()!=digest(p["sha256"]):
            raise ValueError("Segment digest mismatch")
        offset+=length
    if {p.name for p in root.iterdir()}!=expected_names or offset!=size or whole.hexdigest()!=sha:
        raise ValueError("Unexpected files or whole-image digest mismatch")
    if manifest.read_bytes()!=raw:
        raise ValueError("Manifest changed")
    return {"status":"consistent","bytes":size,"sha256":sha,"manifestSha256":manifest_hash,
            "captureScope":scope,"startLba":start,"sourceCapacityBytes":capacity,
            "limitation":"Unsigned record; verifies exported bytes and declared scope, not source authenticity or physical write protection"}

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory")
    parser.add_argument("--trusted-sha256")
    parser.add_argument("--trusted-manifest-sha256")
    args=parser.parse_args()
    try:
        print(json.dumps(verify(args.directory,args.trusted_sha256,args.trusted_manifest_sha256),indent=2))
    except (ValueError,KeyError,TypeError,OSError) as exc:
        parser.exit(1,f"Verification failed: {exc}\n")
