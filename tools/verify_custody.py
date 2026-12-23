#!/usr/bin/env python3
"""Independent custody verification. Python 3; cryptography for ECDSA."""
import argparse
import base64
import hashlib
import json
import sys
import unittest

FIELDS = ("sequence", "caseCode", "evidenceCode", "timestampUtc", "action",
          "actor", "fromHolder", "toHolder", "purpose", "notes", "previousHash")

def event_hash(event):
    canonical = ".".join(base64.urlsafe_b64encode(str(event[k]).encode("utf-8"))
                         .decode("ascii").rstrip("=") for k in FIELDS)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

def verify(root, trusted_fingerprint=None):
    if root["schema"] != "netshield-custody-ledger/1.0":
        raise ValueError("Unsupported schema")
    events = root["events"]
    total = root["totalChainEvents"]
    if len(events) != root["exportedEventsCount"] or len(events) > total:
        raise ValueError("Event count mismatch")
    previous = "0" * 64
    last_seq = 0
    complete = len(events) == total
    for event in events:
        seq = event["sequence"]
        if type(seq) is not int or seq <= last_seq or seq > total:
            raise ValueError("Invalid sequence")
        if event_hash(event) != event["eventHash"]:
            raise ValueError(f"Event {seq}: hash mismatch")
        if seq == last_seq + 1 and event["previousHash"] != previous:
            raise ValueError(f"Event {seq}: link mismatch")
        if seq != last_seq + 1:
            complete = False
        previous, last_seq = event["eventHash"], seq
    result = {"event_hashes_valid": True, "complete_chain": complete,
              "signature_valid": None, "signed_current_full_head": False,
              "trusted_key": False}
    sig = root.get("headSignature")
    if sig:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        if sig["algorithm"] != "SHA256withECDSA":
            raise ValueError("Unsupported signature algorithm")
        der = base64.b64decode(sig["publicKeyBase64"], validate=True)
        fp = hashlib.sha256(der).hexdigest()
        if fp != sig["publicKeyFingerprintSha256"]:
            raise ValueError("Public key fingerprint mismatch")
        if trusted_fingerprint and fp != trusted_fingerprint.lower():
            raise ValueError("Untrusted public key")
        key = serialization.load_der_public_key(der)
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise ValueError("Not an EC public key")
        payload = sig["signedPayload"]
        key.verify(base64.b64decode(sig["signatureBase64"], validate=True),
                   payload.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        result["signature_valid"] = True
        result["trusted_key"] = bool(trusted_fingerprint)
        result["signed_current_full_head"] = bool(events and complete and
            payload == f"netshield-custody-head/v1|seq={last_seq}|hash={previous}")
    return result

class Tests(unittest.TestCase):
    def fixture(self):
        e = dict.fromkeys(FIELDS, "")
        e.update(sequence=1, actor="محقق", previousHash="0"*64)
        e["eventHash"] = event_hash(e)
        return dict(schema="netshield-custody-ledger/1.0", events=[e],
                    totalChainEvents=1, exportedEventsCount=1)
    def test_valid(self):
        self.assertTrue(verify(self.fixture())["complete_chain"])
    def test_tamper(self):
        root = self.fixture()
        root["events"][0]["actor"] = "changed"
        with self.assertRaises(ValueError):
            verify(root)
    def test_subset(self):
        root = self.fixture()
        root["totalChainEvents"] = 2
        self.assertFalse(verify(root)["complete_chain"])
    def test_signature(self):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        root = self.fixture()
        key = ec.generate_private_key(ec.SECP256R1())
        der = key.public_key().public_bytes(serialization.Encoding.DER,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
        payload = "netshield-custody-head/v1|seq=1|hash=" + root["events"][0]["eventHash"]
        root["headSignature"] = dict(algorithm="SHA256withECDSA", signedPayload=payload,
            publicKeyBase64=base64.b64encode(der).decode(),
            publicKeyFingerprintSha256=hashlib.sha256(der).hexdigest(),
            signatureBase64=base64.b64encode(key.sign(payload.encode(), ec.ECDSA(hashes.SHA256()))).decode())
        self.assertTrue(verify(root)["signed_current_full_head"])
        root["headSignature"]["signedPayload"] += "x"
        with self.assertRaises(Exception):
            verify(root)

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("ledger", nargs="?")
    p.add_argument("--trusted-fingerprint")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        unittest.main(argv=[sys.argv[0]])
    elif not args.ledger:
        p.error("ledger required")
    else:
        try:
            with open(args.ledger, encoding="utf-8") as f:
                result = verify(json.load(f), args.trusted_fingerprint)
            print(json.dumps(result, indent=2))
            sys.exit(0 if result["signed_current_full_head"] and result["trusted_key"] else 2)
        except Exception as exc:
            print(f"Verification failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            sys.exit(1)
