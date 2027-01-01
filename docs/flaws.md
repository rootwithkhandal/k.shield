# Flaws, Misconfigurations & Design Review

Defensive source-code and configuration audit of **k.shield** (`com.khandal.kshield.app`, version `1.6.1` / `versionCode = 32`).

## Executive Summary

**Overall security posture is strong.** No critical or high-severity exploitable vulnerabilities were found in the reviewed code paths:

- No `android.permission.INTERNET` permission and zero networking dependencies (enforced by `ci/check-permissions.sh` against `ci/release-permissions.txt`).
- `ShellService` (`IShellService.aidl`) and `RootShell` enforce fixed, allowlisted read-only commands with no general shell-execution endpoint.
- `android:allowBackup="false"` and `data_extraction_rules.xml` block both cloud backup and device-to-device transfer.
- `KShieldActivity` is `exported="false"`; `ScheduledScanService` requires `BIND_JOB_SERVICE`; `ShizukuProvider` requires `INTERACT_ACROSS_USERS_FULL`.
- Report redaction (`PersonalDetails.hide`) is on by default, `ScanSnapshot` v2 stores keyed `HmacSHA256` tokens instead of package names, and release builds are reproducible (`vcsInfo.include = false`, `dependenciesInfo` excluded).

The findings below are **Medium**, **Low**, and **Info** issues verified directly from repository files.

| ID | Category | Severity | Status | Summary | Location |
| --- | --- | --- | --- | --- | --- |
| F-01 | Bug / Compatibility | Medium | Fixed | `TelephonyReader.read()` crashes on Android 8.0–9 (API 26–28) | `platform/android/.../TelephonyReader.kt:45` |
| F-02 | Design Flaw | Medium | Fixed | `RoutedDumpsys` skips Shizuku/Root fallback when own ADB grants are held | `platform/android/.../AndroidDumpsys.kt:74` |
| F-03 | Misconfiguration | Medium | Open | Gradle dependency verification (`verification-metadata.xml`) is not committed | `gradle/` + `.github/workflows/dependency-verification.yml` |
| F-04 | Security / Hardening | Low | Fixed | `RootConfigReader.tapjacking()` omits `FEATURE_PROCESS_DOCDECL = false` | `platform/android/.../root/RootConfigReader.kt:292` |
| F-05 | Security / Hardening | Low | Fixed | Settings `KEY` regex allows a leading hyphen (`-`) | `core/common/.../ShellValidation.kt`, `ShellService.kt`, `RootShell.kt` |
| F-06 | Security / Design | Low | Open | Hardware key attestation chain is not verified against Google roots | `AndroidAttestation.kt:72`, `BootloaderCheck.kt:105` |
| F-07 | Security / Hardening | Low | Fixed | Root shell XML readers do not verify against symlinks | `platform/android/.../root/RootShell.kt:697,717,725` |
| F-08 | Bug / Consistency | Low | Fixed | `RootAccessCheck.ROOT_APPS` and `RootShell.MANAGER_APPS` are out of sync | `core/common/.../RootManagers.kt`, `RootAccessCheck.kt`, `RootShell.kt` |
| F-09 | Reliability / Design | Low | Fixed | `shareReport()` catches `RuntimeException` (`TransactionTooLargeException` Binder limit) | `app/.../KShieldActivity.kt:323` |
| F-10 | Security / Reliability | Low | Fixed | `readDumpsys()` timeout check matches broad line pattern | `core/common/.../ShellValidation.kt`, `AndroidDumpsys.kt` |
| F-11 | Design Flaw | Low | Fixed | Hidden ordering dependency in `RootShell.batchedConfig()` | `platform/android/.../root/RootShell.kt:308` |
| F-12 | Concurrency / Design | Low | Fixed | `ShizukuShell.close()` does not wake a caller waiting in `connect()` | `platform/android/.../shizuku/ShizukuShell.kt:213` |
| F-13 | Defense-in-Depth | Info | Fixed | `snapshot_hmac_key` moved to `AndroidKeyStore` (`kshield-snapshot-hmac`) with one-time migration | `app/.../schedule/ScheduleSettings.kt` |
| F-14 | Hygiene | Info | Fixed | Stale version comment updated in `gradle/libs.versions.toml` (`9.5.3` / `9.9.4`) | `gradle/libs.versions.toml:2` |
| F-15 | Hygiene | Info | Fixed | Duplicate `.claude/` entry removed from `.gitignore` | `.gitignore:17` |
| F-16 | API / Correctness | Info | Fixed | Uses `longVersionCode` (API 28+) in trust & root checks | `AppTrust.kt:61`, `RootShell.kt:267` |
| F-17 | Defense-in-Depth | Info | Fixed | `openLink()` enforces `uri.scheme == "https"` | `app/.../KShieldActivity.kt:362` |
| F-18 | Hardening | Info | Fixed | Bounded `readBoundedFile()` (`Os.fstat` `S_ISREG` + `1 MiB` cap) replaces pre-open `length()` | `RootConfigReader.kt` |
| F-19 | Design Trade-off | Info | Accepted | Unsigned/unverified store packages cannot trigger `WRONG_KEY` | `checks/base/.../StoreKeys.kt:74` |
| F-20 | Design Trade-off | Info | Accepted | `ScanCache` caches `Reading.Unavailable` errors for 30s | `platform/android/.../ScanCache.kt:16` |
| F-21 | Parsing / Design | Info | Fixed | Escape-safe `CN` regex and `ZoneOffset.UTC` expiry dates | `AndroidCertificates.kt`, `SystemCertificatesCheck.kt` |
| F-22 | Design / Diagnostics | Info | Fixed | `ShellBackedSettings` preserves privileged shell failure reason | `platform/android/.../AndroidSettings.kt:61` |

---

## Detailed Findings

### Medium

#### F-01: `TelephonyReader.read()` breaks on Android 8.0–9 (API 26–28)
- **File:** `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/TelephonyReader.kt:45`
- **Issue:** `read()` calls `sub.call("getActiveSubIdList", true)` unconditionally. On Android 8.0–9 (below API 29), `ISub.getActiveSubIdList()` took **zero arguments**, whereas `activeSubscriptionIds()` on line 55 properly gates on `Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q`.
- **Impact:** On API 26–28 devices using Shizuku or Root, `TelephonyReader.read()` throws `NoSuchMethodException` and reports `error=NoSuchMethodException`, leaving dependent checks as `UNKNOWN`.
- **Fix:** Reuse the SDK-gated call from `activeSubscriptionIds()` inside `read()`.

#### F-02: `RoutedDumpsys` does not fall back to Shizuku/Root when own ADB grants are held
- **File:** `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/AndroidDumpsys.kt:74-80`
- **Issue:** `read()` sets `val shell = if (ownGrants) null else shells.active()`. If the user granted `DUMP` and `PACKAGE_USAGE_STATS` via ADB and also connected Shizuku or Root, any service that denies k.shield's own UID (e.g., OEM-restricted `dumpsys` services or services requiring shell/root UID) returns `Permission Denial` without retrying through `shells.active()`.
- **Impact:** Checks that could succeed via an already-connected Shizuku/Root shell remain `UNKNOWN`.
- **Fix:** Attempt `AndroidDumpsys.dump(...)` first (preserving least privilege), and fall back to `shells.active()?.dumpsys(...)` only when the local dump fails with `Permission Denial`.

#### F-03: Gradle dependency verification metadata is not enabled
- **Files:** `gradle/verification-metadata.xml` (absent), `.github/workflows/dependency-verification.yml`, `docs/RELEASING.md`
- **Issue:** While the Gradle wrapper itself is SHA-256 pinned (`distributionSha256Sum`) and a workflow exists to generate `gradle/verification-metadata.xml`, that file is not committed to the repository.
- **Impact:** Gradle does not verify SHA-256 checksums of downloaded plugins and libraries against a committed lockfile during builds. A compromised Maven/Gradle mirror or upstream artifact substitution would not be caught by Gradle.
- **Fix:** Run the `Dependency verification metadata` workflow, review the generated `gradle/verification-metadata.xml`, and commit it so builds enforce artifact checksums.

---

### Low

#### F-04: Inconsistent XML parser hardening in `RootConfigReader.tapjacking()`
- **File:** `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/root/RootConfigReader.kt:292-294`
- **Issue:** `tapjacking()` instantiates `Xml.newPullParser()` without calling `setFeature(XmlPullParser.FEATURE_PROCESS_DOCDECL, false)`. In the same file, `parseMmsPreferences()` (line 105) explicitly disables `FEATURE_PROCESS_DOCDECL`.
- **Impact:** Inconsistent parser hardening in a root-privileged helper reading another app's `shared_prefs` XML file.
- **Fix:** Add `xml.setFeature(XmlPullParser.FEATURE_PROCESS_DOCDECL, false)` in `tapjacking()` (and any other XML pull parsers reading external files).

#### F-05: Settings `KEY` regex permits a leading hyphen (`-`)
- **Files:** `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/shizuku/ShellService.kt:159`, `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/root/RootShell.kt:646`
- **Issue:** `Regex("[a-z0-9_.-]{1,100}")` accepts strings starting with `-` (e.g., `-h`, `--user`). Current callers only supply hardcoded keys, so there is no active injection path.
- **Impact:** Defense-in-depth weakness at the privileged RPC/shell boundary; a leading hyphen could be parsed as a CLI option if ever passed unexpectedly.
- **Fix:** Tighten both regexes to `Regex("[a-z0-9][a-z0-9_.-]{0,99}")`.

#### F-06: Hardware key attestation certificate chain is not verified
- **Files:** `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/AndroidAttestation.kt:72-81`, `checks/base/src/main/kotlin/com/khandal/kshield/app/checks/base/BootloaderCheck.kt:105`
- **Issue:** k.shield checks the attestation challenge and security level, but does not verify the certificate chain signature up to Google's hardware attestation root certificates (documented explicitly in `BootloaderCheck`'s evidence note).
- **Impact:** A compromised OS or attestation hook (e.g., keybox spoofing) can forge a leaf certificate and cause `INTG-1040` to report a hardware-attested `PASS`.
- **Fix:** Optionally bundle Google's current hardware attestation root certificates for offline chain verification (and report unverified chains clearly as a lower-confidence reading). Note that root revocation lists cannot be fetched offline without violating the no-`INTERNET` rule.

#### F-07: Root shell XML readers do not verify against symlinks
- **File:** `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/root/RootShell.kt:609-639`
- **Issue:** `ADB_WIFI_KEYSTORE`, `PREMIUM_SMS`, and `quickShare()` check `[ -e "$f" ]` / `[ -f "$f" ]` in shell snippets executed as root, whereas `RootConfigReader` verifies `canonicalFile == file` to avoid following unexpected symlinks.
- **Impact:** If a compromised privileged/app directory replaced an expected XML file with a symlink (e.g., to a device file or pipe), `head`/`cat`/`abx2xml` could follow it. (`RootShell` timeouts and `MAX_CHARS` limit runaway reads.)
- **Fix:** Guard shell reads with `[ ! -L "$f" ]` (and verify parent directory isn't a symlink where appropriate), or migrate those reads to `RootConfigReader`.

#### F-08: `RootAccessCheck.ROOT_APPS` and `RootShell.MANAGER_APPS` are out of sync
- **Files:** `checks/base/src/main/kotlin/com/khandal/kshield/app/checks/base/RootAccessCheck.kt:92-106`, `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/root/RootShell.kt:647-654`
- **Issue:**
  - `com.sukisu.ultra` (SukiSU Ultra) is in `RootShell.MANAGER_APPS` but **missing** from `RootAccessCheck.ROOT_APPS`.
  - `io.github.vvb2060.magisk` (Magisk Alpha) is in `RootAccessCheck.ROOT_APPS` but **missing** from `RootShell.MANAGER_APPS`.
- **Impact:** Inconsistent root manager detection between `INTG-1050` (base check) and `RootShell.status()`.
- **Fix:** Share a single canonical map of known root manager package names between both components (or keep them aligned with a unit test).

#### F-09: `shareReport()` sends the full Markdown report via `Intent.EXTRA_TEXT`
- **File:** `app/src/main/kotlin/com/khandal/kshield/app/KShieldActivity.kt:316-327`
- **Issue:** `ACTION_SEND` puts the entire rendered Markdown string directly into `Intent.EXTRA_TEXT` without a size check or `try/catch` for `TransactionTooLargeException`.
- **Impact:** On devices with many installed apps and verbose findings, sharing a report can exceed Android's ~1 MB Binder transaction limit and crash the app.
- **Fix:** Write large reports to a temporary cache file and share via a non-exported `FileProvider` URI (or guard `startActivity` and prompt the user to use **Save report** when over a safe byte threshold).

#### F-10: `readDumpsys()` timeout detection matches a broad substring pattern
- **File:** `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/AndroidDumpsys.kt:101-102`
- **Issue:** Any output containing a line starting with `*** SERVICE ` (ignoring leading whitespace) and containing `TIMEOUT` anywhere on that line causes the entire dump to be rejected as timed out.
- **Impact:** Accidental or crafted strings inside a dump (e.g., app/notification text or diagnostic strings) could trigger a false `UNKNOWN` result.
- **Fix:** Match the exact AOSP dumpsys timeout marker regex, e.g., `Regex("^\\*\\*\\* SERVICE '[^']+' DUMP TIMEOUT \\(\\d+ms\\) EXPIRED \\*\\*\\*$")`.

#### F-11: Hidden call-order dependency in `RootShell.batchedConfig()`
- **File:** `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/root/RootShell.kt:308-320`
- **Issue:** On Android 11–13 (API 30–33), `configBatch` is only populated when `key == "lsposed"` is requested first (`if (configBatch == null && key == "lsposed")`).
- **Impact:** Reordering checks or invoking `usb` / `hotspot` before `lsposed` silently disables batching and spawns separate `app_process` JVMs under root.
- **Fix:** Populate `configBatch` whenever `configBatch == null && key in CONFIG_BATCH_KEYS` (still falling back to single-key reads if the batch fails).

#### F-12: `ShizukuShell.close()` does not wake a concurrent `connect()` caller
- **File:** `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/shizuku/ShizukuShell.kt:213-226`
- **Issue:** `close()` clears listeners and unbinds the service, but does not count down or clear `pending` under `lock`.
- **Impact:** If `close()` runs while another thread is blocked inside `latch.await(CONNECT_TIMEOUT_MILLIS)`, that caller waits the full 10 seconds before returning `false`.
- **Fix:** Under `synchronized(lock)`, call `pending?.countDown()` and set `pending = null` inside `close()`.

---

### Info / Defense-in-Depth & Hygiene

#### F-13: `snapshot_hmac_key` stored in plaintext `SharedPreferences`
- **File:** `app/src/main/kotlin/com/khandal/kshield/app/schedule/ScheduleSettings.kt:64-72`
- **Notes:** The 32-byte `HmacSHA256` key used by `ScanSnapshot` is stored as hex in `settings` `SharedPreferences`. It is protected from other non-root apps (`MODE_PRIVATE`, `allowBackup="false"`, `data_extraction_rules.xml`), and never exported. Moving it into Android Keystore (`SecretKey` with `HmacSHA256`) would add defense-in-depth against offline/root extraction of `SharedPreferences`.

#### F-14: Stale toolchain version comment in `gradle/libs.versions.toml`
- **File:** `gradle/libs.versions.toml:2-3`
- **Notes:** The comment says `AGP 9.5.1, Kotlin 2.4.21, Gradle 9.9.0`, whereas the actual versions are `agp = "9.5.3"` and `gradle-9.9.4` (`gradle/wrapper/gradle-wrapper.properties:3`). Update or remove the duplicated version numbers from the comment.

#### F-15: Duplicate `.claude/` line in `.gitignore`
- **File:** `.gitignore:17-18`
- **Notes:** `.claude/` appears twice consecutively. Remove the duplicate line.

#### F-16: Deprecated 32-bit `PackageInfo.versionCode`
- **Files:** `app/src/main/kotlin/com/khandal/kshield/app/AppTrust.kt:52`, `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/root/RootShell.kt:264`
- **Notes:** Both use `versionCode` instead of `longVersionCode` (API 28+), which omits the upper 32 bits (`versionCodeMajor`). Use `if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()`.

#### F-17: `openLink()` does not restrict URI schemes
- **File:** `app/src/main/kotlin/com/khandal/kshield/app/KShieldActivity.kt:340-346`
- **Notes:** `Intent(Intent.ACTION_VIEW, Uri.parse(url))` currently receives only hardcoded constants, so there is no active risk. Adding a scheme check (`https` only) prevents accidental launch of unexpected URI handlers in future changes.

#### F-18: Pre-open `length()` check in `RootConfigReader`
- **Files:** `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/root/RootConfigReader.kt:89`, `RootConfigReader.kt:290`
- **Notes:** Both check `active.length() > 1_048_576` before opening `active.inputStream()`. Wrapping the stream with a bounded byte reader eliminates the minor TOCTOU window.

#### F-19: Unverified store packages cannot trigger `WRONG_KEY` (documented trade-off)
- **File:** `checks/base/src/main/kotlin/com/khandal/kshield/app/checks/base/StoreKeys.kt:74-82, 113`
- **Notes:** `org.fdroid.basic`, `com.machiav3lli.fdroid`, and `foundation.e.apps` have `emptyList()` keys and `allKeysKnown = false`, so `StoreKeys.verify()` never returns `WRONG_KEY` for them (reporting `UNVERIFIED` / `UNKNOWN` in `SUSP-5009` instead). Intentional because those projects do not publish a single canonical signing key.

#### F-20: `ScanCache` caches `Reading.Unavailable` for 30 seconds
- **File:** `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/ScanCache.kt:16-20`
- **Notes:** Transient errors are cached for the duration of a scan window just like successful readings, preventing retries until the next scan or `clear()`. Acceptable trade-off to avoid repeated failing binder calls.

#### F-21: Certificate CN regex and timezone-dependent expiry date
- **Files:** `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/AndroidCertificates.kt:26-28`, `checks/base/src/main/kotlin/com/khandal/kshield/app/checks/base/SystemCertificatesCheck.kt:150`
- **Notes:** `Regex("CN=([^,]+)")` truncates distinguished names containing escaped commas (`\,`), and `ZoneId.systemDefault()` shifts certificate expiry dates across timezones. Using `javax.security.auth.x500.X500Principal` / RFC 2253 parsing and `ZoneOffset.UTC` would be more consistent.

#### F-22: `ShellBackedSettings` discards privileged shell failure details
- **File:** `platform/android/src/main/kotlin/com/khandal/kshield/app/platform/AndroidSettings.kt:55`
- **Notes:** When a local read fails (`Reading.Unavailable`) and the Shizuku/Root shell read also fails, `.takeIf { it is Reading.Value } ?: own` discards the shell's error message, making troubleshooting harder.
