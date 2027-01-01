# Publishing k.shield to Google Play Store (Individual Student Developer Guide)

Step-by-step checklist and walkthrough for publishing **k.shield** (`com.khandal.kshield.app`) on Google Play as an individual personal developer account.

> **Reality check for security-audit apps:** Google Play tightly reviews `android.permission.QUERY_ALL_PACKAGES` and requires a **14-day closed test with at least 12 opted-in testers** for personal accounts before unlocking Production. F-Droid, GitHub Releases, Obtainium, and OpenAPK have no fee and no `QUERY_ALL_PACKAGES` restriction — keep them as companion/backup channels.

---

## 1. Before You Pay / Start

- [ ] **Decide on your package ID permanently:** `com.khandal.kshield.app` cannot be changed after first upload.
- [ ] **Finish pre-release code items:**
  - [ ] Close **`F-03`**: run `.\gradlew.bat --write-verification-metadata sha256`, review, and commit `gradle/verification-metadata.xml`.
  - [ ] Close **`F-06`**: pin Google's official Hardware Attestation Root CAs in `AndroidAttestation.kt` (`INTG-1040`), or document clearly that attestation chain verification is pending.
  - [ ] Commit your latest changes (`PRIVILEGED_TIERS_ENABLED = false`, `Testing.md`, etc.) to `main`.
  - [ ] Run full verification: `.\gradlew.bat check`
- [ ] **Confirm your privacy policy URL is live** (required by Play even for offline apps), e.g. `https://kshield.khandal.tech/privacy`:
  - State plainly: *zero `INTERNET` permission, zero analytics, zero ads, zero data collected or shared; all checks and reports stay on-device unless the user explicitly exports/shares a report.*
- [ ] **Confirm contact email works:** `contact@khandal.tech` (Google verifies it and displays it on the store listing).
- [ ] **Note on Shizuku / Root:** Both are currently disabled and labeled **Coming soon** (`AndroidPlatform.PRIVILEGED_TIERS_ENABLED = false`). Mention that clearly in your release notes and Play reviewer instructions so reviewers only expect Base + optional ADB tiers.

---

## 2. Create Your Google Play Developer Account

- [ ] Go to [play.google.com/console](https://play.google.com/console) and choose **Personal account** (not Organization).
- [ ] Pay the **one-time \$25 USD** registration fee (requires an international-enabled debit/credit card).
- [ ] Complete **identity verification** (takes 1–7 days):
  - Government photo ID (must match your legal name and address).
  - Legal address (students: use your permanent home address if hostel address doesn't match ID).
  - Phone number & email verification.
- [ ] **Student privacy tip:** Google Play displays your **legal name and country** publicly on personal developer listings (and address if you ever sell paid apps/IAPs; keeping `k.shield` **100% free with no ads/IAPs** avoids exposing a full home address).

---

## 3. Generate Your Real Release Keystore (Do NOT Use `debug.keystore`)

Never upload `app-release-debug-signed.apk` or lose your upload key.

1. Generate a private 4096-bit RSA upload keystore outside the repo:
   ```powershell
   New-Item -ItemType Directory -Force C:\secure | Out-Null
   & "C:\Program Files\Java\jdk-27.0.1.1\bin\keytool.exe" -genkeypair -v `
     -keystore C:\secure\kshield-upload.jks `
     -alias kshield-upload `
     -keyalg RSA -keysize 4096 -validity 10000
   ```
2. **Back up `C:\secure\kshield-upload.jks` + its password** in two safe offline places (e.g., encrypted USB + password manager). Never commit it to GitHub.
3. Add a git-ignored `e:\droynis\keystore.properties` locally:
   ```properties
   storeFile=C:/secure/kshield-upload.jks
   storePassword=YOUR_STORE_PASSWORD
   keyAlias=kshield-upload
   keyPassword=YOUR_KEY_PASSWORD
   ```
4. Print the certificate SHA-256 (for GitHub Actions `EXPECTED_CERTIFICATE` and release notes):
   ```powershell
   & "C:\Program Files\Java\jdk-27.0.1.1\bin\keytool.exe" -list -v `
     -keystore C:\secure\kshield-upload.jks -alias kshield-upload
   ```

---

## 4. Build the Signed Android App Bundle (`.aab`)

Google Play requires **`.aab`**, not `.apk`.

1. Verify `versionCode` and `versionName` in `app/build.gradle.kts` (`versionCode` must increase on every single Play upload: `32`, `33`, `34`, …).
2. Build the signed bundle:
   ```powershell
   $env:JAVA_HOME = 'C:\Program Files\Java\jdk-27.0.1.1'
   $env:ANDROID_HOME = 'C:\Users\nyx\AppData\Local\Android\Sdk'
   .\gradlew.bat :app:bundleRelease --no-configuration-cache --no-build-cache
   ```
3. Output path: `app\build\outputs\bundle\release\app-release.aab`
4. Verify no `INTERNET` permission leaked into the bundle/APK:
   ```powershell
   .\gradlew.bat :app:assembleRelease --no-configuration-cache --no-build-cache
   ```
   and confirm `aapt2 dump permissions` still lists exactly the 12 entries in `ci/release-permissions.txt`.
5. **Re-check `dependenciesInfo`:** `app/build.gradle.kts` sets `includeInBundle = false` for F-Droid reproducibility — if Play Console ever requests dependency metadata, note it and review before changing F-Droid compatibility.

---

## 5. Create App & Fill Store Listing in Play Console

- [ ] Click **Create app**:
  - App name: `k.shield`
  - Default language: `English (United States)` (also add `Traditional Chinese (zh-TW)` since `values-zh-rTW` exists!)
  - App or Game: **App**
  - Free or Paid: **Free**
- [ ] **Upload graphic assets** (already generated in this repo!):
  - App icon (`512×512` PNG): `fastlane/metadata/android/en-US/images/icon.png`
  - Feature graphic (`1024×500` PNG): `fastlane/metadata/android/en-US/images/featureGraphic.png`
  - Phone screenshots (upload at least 2, you have 5): `fastlane/metadata/android/en-US/images/phoneScreenshots/`
    - *(Tip: retake screenshots before final submission if old screenshots show the pre-Hyperbox UI or owl icons!)*
- [ ] **Descriptions** (adapt from `fastlane/metadata/android/en-US/short_description.txt` and `full_description.txt`):
  - Short description (≤ 80 chars)
  - Full description (≤ 4,000 chars) — clearly state: read-only, offline, zero `INTERNET`, no telemetry, Shizuku & Root tiers marked **Coming soon**.
- [ ] **Category & contact details:**
  - Category: **Tools**
  - Email: `contact@khandal.tech`
  - Website: `https://kshield.khandal.tech/`

---

## 6. Complete App Content Declarations (Crucial!)

| Section | What to Answer |
| --- | --- |
| **Privacy policy** | `https://kshield.khandal.tech/privacy` |
| **App access** | "All functionality is available without special access" (no login/account). Add a reviewer note explaining ADB grants are optional and Shizuku/Root are **Coming soon**. |
| **Ads** | No, my app does not contain ads. |
| **Content rating (IARC)** | Utility / Tool; no violence, no UGC, no location sharing, no purchases → typically **Everyone / PEGI 3**. |
| **Target audience** | `18+` (avoid extra Children/Families policy review since it's a technical security audit tool). |
| **News / COVID-19 / Financial / Health / Government** | Select **No** for all. |
| **Data safety** | **Data collected:** None. **Data shared:** None. (Zero `INTERNET` permission; everything stays local unless exported by the user.) |
| **Advertising ID** | **No** (does not use Advertising ID). |
| **`QUERY_ALL_PACKAGES` declaration** ⚠️ | **Most common rejection point — write carefully!** |

### How to Fill Out the `QUERY_ALL_PACKAGES` Declaration

- **Category:** *Security / Anti-malware / On-device privacy & security audit* (core user-facing functionality).
- **Short justification template:**
  > k.shield is a strictly offline, read-only Android security and privacy audit tool with zero `INTERNET` permission. Its core functionality requires enumerating installed packages and inspecting their requested/granted permissions, installation sources, signing certificates, target SDK levels, accessibility/admin status, and exported metadata so users can identify privacy and security risks on their own device. Package lists never leave the device.
- **Record a short 30–60s video** (unlisted YouTube link) showing:
  1. Opening `k.shield`
  2. Running a scan
  3. Opening **Apps to review** / **Device → Permissions** showing why broad package visibility is core functionality.
- **Backup plan if Play rejects `QUERY_ALL_PACKAGES`:**
  1. Appeal once pointing to zero `INTERNET` permission + your video.
  2. If permanently denied, publish `k.shield` on **F-Droid**, **GitHub Releases**, **Obtainium**, and **OpenAPK** (already configured in `fastlane/` and [`README.md`](../README.md)!).

*(Also check `POST_NOTIFICATIONS` / `BLUETOOTH_CONNECT`: both are optional runtime grants requested only when the user enables scheduled-scan notifications or manually grants Bluetooth access in App info — state that in reviewer notes if asked.)*

---

## 7. App Signing & Release Tracks

1. **Enroll in Google Play App Signing** (mandatory for new apps):
   - Play keeps the distribution signing key; your `kshield-upload.jks` is the **upload key**.
   - **Important:** Record the *Play App Signing* certificate SHA-256 too (users installing from Play will get updates signed by Google's key, whereas GitHub/F-Droid users keep their respective signing key — note that in your README!).
2. **Start with Internal Testing** (fast, reviews rarely block):
   - Upload `app-release.aab`
   - Add your own email, install from the Play link on your primary phone, and run [Testing.md](Testing.md) for a sanity check.
3. **Run the mandatory Closed Testing (Personal Accounts):**
   - Recruit **at least 12 real testers** (classmates, friends, family with Android phones — must stay opted in for **14 continuous days**).
   - Share your opt-in link, collect feedback, fix any OEM bugs you find, and upload an updated `.aab` with an incremented `versionCode` if you make fixes.
   - Ask testers to genuinely open and run scans — Google reviews tester engagement when unlocking Production.
4. **Apply for Production Access:**
   - After 14 continuous days with ≥12 opted-in testers, answer Play Console's production readiness questionnaire honestly (how you recruited testers, what bugs/feedback you got, and what you fixed).
   - Approval typically takes 1–3 days.
5. **Roll out to Production:**
   - Start with a **20–50% staged rollout** for 24–48 hours, watch **Android Vitals** (crashes/ANRs), then expand to **100%**.

---

## 8. Post-Publish Checklist

- [ ] Verify the live Play listing installs cleanly and matches your screenshots/descriptions.
- [ ] Check **Android Vitals** and **Pre-launch report** (Play automatically tests your `.aab` on virtual/physical devices and flags crashes, accessibility issues, and warnings).
- [ ] Save the Play-generated R8 `mapping.txt` (`app/build/outputs/mapping/release/mapping.txt`) — Play Console lets you upload it automatically or manually to deobfuscate crash stack traces.
- [ ] Keep [README.md](../README.md) accurate: mention that Play Store builds are signed with Google Play App Signing (cannot be cross-updated with F-Droid or GitHub APK builds without uninstalling first).
- [ ] Whenever you later re-enable **Shizuku** / **Root** (`PRIVILEGED_TIERS_ENABLED = true`), bump `versionCode`/`versionName`, re-verify `ci/release-permissions.txt`, and update your Play Store "What's new" and reviewer notes.

---

## Official Links

- Play Console: https://play.google.com/console
- `QUERY_ALL_PACKAGES` policy: https://support.google.com/googleplay/android-developer/answer/10158779
- Personal account testing requirements (12 testers / 14 days): https://support.google.com/googleplay/android-developer/answer/14151465
- Data Safety form guide: https://support.google.com/googleplay/android-developer/answer/10787469
