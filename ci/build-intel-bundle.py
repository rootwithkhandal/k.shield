#!/usr/bin/env python3
"""Build and sign a static k.shield offline threat-intelligence bundle (schema v1).

Output matches `IntelBundleVerifier` in `core/report/.../IntelBundle.kt` byte-for-byte:
  canonicalMessage = "kshield-intel\\n{schema}\\n{datasetType}\\n{seq}\\n{issued}\\n{expires}\\n{sha256(payloadJson)}"
  signature        = Base64(DER(SHA256withECDSA(P-256, canonicalMessage)))

Fetches only open-licensed public feeds over plain HTTPS GET (zero API keys, zero telemetry).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
DATASET_TYPE = "kshield-open-intel"
DATASET_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
MAX_FEED_BYTES = 10 * 1024 * 1024
EXPIRY_SECONDS = 7 * 24 * 60 * 60

# Open-licensed static feeds (check upstream licenses before redistributing).
STALKERWARE_URL = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.json"
EXODUS_TRACKERS_URL = "https://reports.exodus-privacy.eu.org/api/trackers"


def canonical_message(
    schema_version: int,
    dataset_type: str,
    sequence_number: int,
    issued_at: int,
    expires_at: int,
    payload_json: str,
) -> bytes:
    if not DATASET_TYPE_RE.match(dataset_type):
        raise ValueError(f"Invalid dataset_type: {dataset_type!r}")
    if sequence_number <= 0:
        raise ValueError(f"sequence_number must be positive: {sequence_number}")
    if expires_at < issued_at:
        raise ValueError("expires_at precedes issued_at")
    payload_sha256 = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
    message = (
        f"kshield-intel\n"
        f"{schema_version}\n"
        f"{dataset_type}\n"
        f"{sequence_number}\n"
        f"{issued_at}\n"
        f"{expires_at}\n"
        f"{payload_sha256}"
    )
    return message.encode("utf-8")


def fetch_json(url: str) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": "kshield-intel-builder/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read(MAX_FEED_BYTES + 1)
    if len(data) > MAX_FEED_BYTES:
        raise ValueError(f"Feed exceeded {MAX_FEED_BYTES} bytes: {url}")
    return json.loads(data.decode("utf-8"))


def build_payload(stalkerware_raw: Any, exodus_raw: Any) -> dict[str, Any]:
    stalkerware_packages: set[str] = set()
    stalkerware_certs: set[str] = set()

    if isinstance(stalkerware_raw, list):
        for entry in stalkerware_raw:
            if not isinstance(entry, dict):
                continue
            for pkg in entry.get("packages") or []:
                if isinstance(pkg, str) and PACKAGE_RE.match(pkg):
                    stalkerware_packages.add(pkg)
            for cert in entry.get("certificates") or []:
                if isinstance(cert, str):
                    clean = cert.replace(":", "").strip().lower()
                    if re.fullmatch(r"[0-9a-f]{64}", clean):
                        stalkerware_certs.add(clean)

    tracker_signatures: set[str] = set()
    trackers = exodus_raw.get("trackers") if isinstance(exodus_raw, dict) else None
    if isinstance(trackers, dict):
        for info in trackers.values():
            if not isinstance(info, dict):
                continue
            code_sig = info.get("code_signature")
            if isinstance(code_sig, str):
                for part in code_sig.split("|"):
                    token = part.strip().rstrip(".")
                    if token and len(token) <= 128 and "\n" not in token:
                        tracker_signatures.add(token)

    return {
        "sources": {
            "stalkerware": "AssoEchap/stalkerware-indicators",
            "trackers": "Exodus Privacy",
        },
        "stalkerwarePackages": sorted(stalkerware_packages),
        "stalkerwareCertSha256": sorted(stalkerware_certs),
        "trackerSignatures": sorted(tracker_signatures),
    }


def sign_ecdsa_p256(message: bytes, private_key_pem: bytes) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("INTEL_SIGNING_KEY_PEM must be an ECDSA P-256 (secp256r1) private key")
    sig = key.sign(message, ec.ECDSA(hashes.SHA256()))
    encoded = base64.b64encode(sig).decode("ascii")
    if len(encoded) > 256:
        raise ValueError(f"Encoded signature unexpectedly long: {len(encoded)}")
    return encoded


def make_bundle(
    payload: dict[str, Any],
    sequence_number: int,
    signer_key_id: str,
    private_key_pem: bytes,
    now: int | None = None,
) -> dict[str, Any]:
    issued_at = int(time.time()) if now is None else now
    expires_at = issued_at + EXPIRY_SECONDS
    payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    message = canonical_message(
        SCHEMA_VERSION, DATASET_TYPE, sequence_number, issued_at, expires_at, payload_json
    )
    signature_b64 = sign_ecdsa_p256(message, private_key_pem)
    return {
        "schemaVersion": SCHEMA_VERSION,
        "datasetType": DATASET_TYPE,
        "sequenceNumber": sequence_number,
        "issuedAtEpochSeconds": issued_at,
        "expiresAtEpochSeconds": expires_at,
        "signerKeyId": signer_key_id,
        "signatureBase64": signature_b64,
        "payloadJson": payload_json,
    }


def self_test() -> int:
    msg = canonical_message(1, "kshield-open-intel", 42, 1000, 2000, '{"items":[]}')
    expected_hash = hashlib.sha256(b'{"items":[]}').hexdigest()
    assert msg.decode("utf-8") == f"kshield-intel\n1\nkshield-open-intel\n42\n1000\n2000\n{expected_hash}"
    payload = build_payload(
        [{"packages": ["com.bad.app", "../evil"], "certificates": ["AA:" * 31 + "AA"]}],
        {"trackers": {"1": {"code_signature": "com.tracker.one.|com.tracker.two"}}},
    )
    assert payload["stalkerwarePackages"] == ["com.bad.app"]
    assert len(payload["stalkerwareCertSha256"]) == 1
    assert payload["trackerSignatures"] == ["com.tracker.one", "com.tracker.two"]
    print("self-test OK")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=Path("dist/intel/latest.json"))
    parser.add_argument("--sequence", type=int, required=False)
    parser.add_argument("--key-id", default=os.environ.get("INTEL_SIGNER_KEY_ID", "kshield-intel-1"))
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    pem = os.environ.get("INTEL_SIGNING_KEY_PEM", "").encode("utf-8")
    if not pem:
        print("error: INTEL_SIGNING_KEY_PEM environment variable is required", file=sys.stderr)
        return 1

    seq = args.sequence if args.sequence is not None else int(time.time())
    stalkerware_raw = fetch_json(STALKERWARE_URL)
    exodus_raw = fetch_json(EXODUS_TRACKERS_URL)
    payload = build_payload(stalkerware_raw, exodus_raw)
    bundle = make_bundle(payload, seq, args.key_id, pem)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"wrote {args.out}: seq={seq}, "
        f"stalkerware={len(payload['stalkerwarePackages'])}, "
        f"certs={len(payload['stalkerwareCertSha256'])}, "
        f"trackers={len(payload['trackerSignatures'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
