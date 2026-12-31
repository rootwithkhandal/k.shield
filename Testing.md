# 7-Day Primary Phone Testing Guide

Practical checklist for testing **k.shield** (`com.khandal.kshield.app`, v`1.6.1`) on a primary Android phone (Android 8.0+).

k.shield is strictly **read-only**, has **zero `INTERNET` permission** (`12/12` permissions verified against `ci/release-permissions.txt`), sets `android:allowBackup="false"`, and never modifies device settings or files.

## 1. Install

- Sideload `app/build/outputs/apk/release/app-release-debug-signed.apk` (or `app-debug.apk`).
- Play Protect may warn about an unknown/unverified developer — expected for a sideloaded debug-signed APK.
- **Note:** You must uninstall this debug-signed build before later installing a release-signed build (Android blocks updates signed with a different key).

## 2. Day-by-Day Test Plan

| Day | Focus | What to Check |
| --- | --- | --- |
| **Day 1** | Base tier & UI | Run a full scan with no extra grants. Check Hyperbox UI layout (light/dark + accents), **Dashboard**, **Checks**, **Device**, and **Reports** tabs. |
| **Day 2** | Security insights | On **Reports**, verify **Security insights** card: Posture/Confidence scores, compounding risks, Attack surface paths, all 4 Baseline chips (`Standard`, `Strict`, `High Security`, `Enterprise`), Passive network exposure, and Remediation counts (Assisted vs Guided). |
| **Day 3** | Reports & privacy | Save and share both **Markdown** and **JSON** with **Hide personal details** ON. Confirm no Wi-Fi SSIDs, IPs, Private DNS hosts, or trusted computer names leak. Verify large shares show a clean fallback message instead of crashing. |
| **Day 4** | App icons & trust | Switch between all 6 face-art launcher icons (`⋮ › App icon`). Mute one check and confirm it leaves the score. Trust one app in **Apps to review** and confirm scoped trust persists across rescans. |
| **Day 5** | Scheduled scans | Enable **Daily** scheduled scans (with notifications ON, then test OFF). Reboot the phone and confirm the job stays scheduled and late/throttled runs are flagged accurately. Confirm no crashes or spurious "new app" alerts from `AndroidKeyStore` HMAC tokens. |
| **Day 6** | Higher tiers (optional) | Grant ADB permissions (`DUMP`, `PACKAGE_USAGE_STATS`) or connect **Shizuku** and compare extra checks. Only enable **Root** if you want to test it — it is off by default; keep it off when finished. |
| **Day 7** | Accuracy & cleanup | Review all `UNKNOWN` / `UNSUPPORTED` / `FAIL` findings against real Settings values to catch OEM-specific false positives or false `PASS` results. |

## 3. Optional ADB Tier Commands

Grant (survives reboots):

```sh
adb shell pm grant com.khandal.kshield.app android.permission.DUMP
adb shell pm grant com.khandal.kshield.app android.permission.PACKAGE_USAGE_STATS
```

Revoke when finished:

```sh
adb shell pm revoke com.khandal.kshield.app android.permission.DUMP
adb shell pm revoke com.khandal.kshield.app android.permission.PACKAGE_USAGE_STATS
```

## 4. Known Limits to Keep in Mind

- **Hardware attestation (`INTG-1040` / `F-06`):** Challenge and `KeyDescription` are verified, but X.509 chain validation against pinned Google Hardware Attestation Root CAs is not yet implemented.
- **Dependency lockfile (`F-03`):** `gradle/verification-metadata.xml` is not yet committed.
- **OEM Keystore migration:** If upgrading from an older build that had plaintext `snapshot_hmac_key` in `SharedPreferences`, watch logcat/crashes on first scan during the one-time `AndroidKeyStore` migration and `.commit()` purge.
- **Uninstall:** Removing k.shield clears all local history, preferences, and snapshots cleanly.

## 5. Issue Log Template

For every bug, crash, or wrong result, note:

- **Device & OS:** `<brand model>, Android <version>, patch <YYYY-MM-DD>`
- **Tier:** `Base | ADB | Shizuku | Root`
- **Check / Screen:** `<ID or tab>`
- **Expected vs Observed:** `<what Settings shows vs what k.shield reported>`
- **Evidence / Notes:** `<redact personal identifiers before sharing>`
