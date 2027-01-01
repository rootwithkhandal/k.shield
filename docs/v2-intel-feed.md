# v2 Update — Static Signed Threat-Intelligence Feed (Coming Soon)

**Status:** Coming soon in **k.shield v2** (pipeline scaffolding built; in-app import UI pending).

## Overview

k.shield v2 adds support for an optional, **static, cryptographically signed threat-intelligence feed** generated daily from open-licensed public sources — while preserving k.shield's **zero-`INTERNET`**, zero-telemetry design.

## Core Privacy & Security Guarantees

- **Static signed feed only:** Hosted at a single fixed HTTPS URL (e.g., `https://kshield.khandal.tech/intel/latest.json`) and built daily by GitHub Actions from open-licensed feeds (`AssoEchap/stalkerware-indicators`, `Exodus Privacy`, with optional `abuse.ch` CC0 support).
- **No third-party API keys in the APK:** Never embeds VirusTotal, Malwarebytes, or AbuseIPDB keys.
- **Zero data uploaded:** Plain static `GET` only — never sends app lists, APK/cert hashes, device model, Android version, or scan results.
- **Main APK stays zero-`INTERNET`:** `AndroidManifest.xml` and `ci/release-permissions.txt` remain unchanged. Users import `latest.json` offline via Android SAF (or an optional separate companion updater app).
- **Verified before use:** Every bundle must pass `IntelBundleVerifier` (`SHA256withECDSA` P-256 against a pinned public key, strict `DATASET_TYPE` regex, `sequenceNumber > 0`, rollback rejection, expiry warning, and `signatureBase64 <= 256`).

## Files Included

| File | Purpose |
| --- | --- |
| `core/report/src/main/kotlin/com/khandal/kshield/app/report/IntelBundle.kt` | Pure-JVM `SHA256withECDSA` (P-256) signature, rollback, and expiry verifier |
| `core/report/src/test/kotlin/com/khandal/kshield/app/report/IntelBundleTest.kt` | Unit tests covering valid, expired, tampered, rollback, unknown-key, and malformed bundles |
| `ci/build-intel-bundle.py` | Fetches open-licensed feeds over plain HTTPS GET and signs `latest.json` matching `IntelBundleVerifier` byte-for-byte |
| `.github/workflows/intel-feed.yml` | Daily GitHub Actions workflow (`04:00 UTC`) building and signing `dist/intel/latest.json` |

## Setup (Maintainer)

1. Generate a private ECDSA P-256 keypair offline (never commit `intel-private.pem`):
   ```sh
   openssl ecparam -name prime256v1 -genkey -noout -out intel-private.pem
   openssl ec -in intel-private.pem -pubout -out intel-public.pem
   ```
2. Store the contents of `intel-private.pem` in GitHub Actions secret **`INTEL_SIGNING_KEY_PEM`** (optional var: `INTEL_SIGNER_KEY_ID`, default `kshield-intel-1`).
3. Publish the generated `dist/intel/latest.json` artifact to `https://kshield.khandal.tech/intel/latest.json` (e.g., Cloudflare Pages / GitHub Pages).
4. Pin `intel-public.pem` inside the app when wiring the v2 SAF importer and activating `SUSP-5007`.

## Remaining for v2 Launch

- Pin the maintainer's public ECDSA P-256 key (`intel-public.pem`).
- Add SAF (`OpenDocument`) bundle import UI and dataset provenance display (source, date, expiry).
- Wire imported entries into `SUSP-5007` and `AppRiskProfiler`.
- Add optional `abuse.ch` CC0 indicator parsing and pin GitHub Action commit SHAs in `intel-feed.yml`.
- Verify live upstream feed schemas and licenses on the first workflow run.
