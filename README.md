# k.shield

<h4 align="center">
  Building a more transparent, privacy-conscious and security-aware Android ecosystem.
</h4>
<p align="center">
  <img src="art/kshield-privacy-poster.jpg" width="560" alt="k.shield minimal geometric shields. Be whoever you want to be. We will never know. k.shield does not connect to the internet or collect telemetry.">
</p>

<img src="fastlane/metadata/android/en-US/images/icon.png" width="96" align="right" alt="">

A read-only security and privacy audit for Android. k.shield
checks the phone it runs on, explains every finding, shows the evidence and opens the Settings
screen that fixes it. It never changes anything itself.

[Visit the k.shield website](https://kshield.khandal.tech/)

- **140+ checks** in six areas: device integrity, access control, app security, privacy, suspicious
  apps, and network and radios. Full list: [docs/CHECKS.md](docs/CHECKS.md).
- **Private:** no `INTERNET` permission, no Google Play Services, no analytics. Nothing leaves the
  phone unless you share a report.
- **Honest:** a check passes only on a value it actually read. When Android won't say, the result
  is Unknown, never Passed.

> **Scope.** k.shield audits device settings, app access and activity that Android exposes.
> Its findings help you decide what to review. k.shield never removes anything.

## Install

Android 8.0 or later.

| Source                                                                                                                                                                                                                                                                                                                                 |                                                                                        |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| [<img src="https://fdroid.gitlab.io/artwork/badge/get-it-on.png" alt="Get it on F-Droid" height="60">](https://f-droid.org/en/packages/com.khandal.kshield.app/)                                                                                                                                                                       | Built by F-Droid from the tagged source; can arrive a few days after a release.        |
| [<img src="art/badge_obtainium.png" alt="Get it on Obtainium" height="60">](https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22com.khandal.kshield.app%22%2C%22url%22%3A%22https%3A%2F%2Fgithub.com%2Frootwithkhandal%2Fk.shield%22%2C%22author%22%3A%22rootwithkhandal%22%2C%22name%22%3A%22k.shield%22%7D) | Installs each GitHub release directly. Pre-releases only with **Include prereleases**. |
| [<img src="art/badge_openapk.png" alt="Get it on OpenAPK" height="60">](https://www.openapk.net/kshield/com.khandal.kshield.app/)                                                                                                                                                                                                      | Download the official k.shield APK via OpenAPK.                                        |
| [<img src="art/badge_github_releases.png" alt="Get it from GitHub Releases" height="60">](https://github.com/rootwithkhandal/k.shield/releases)                                                                                                                                                                                         | The APK, with a checksum and a GitHub build attestation.                               |

To verify a GitHub download:

```sh
sha256sum -c kshield-<version>.apk.sha256
gh attestation verify kshield-<version>.apk --repo rootwithkhandal/k.shield
```

Each release lists the signing certificate's SHA-256. Check it on first install (for example with
AppVerifier); Android then refuses any update signed with another key.

## Tiers

Most checks need nothing. More access unlocks more checks; each tier also runs the ones before it.

| Tier    | Setup                                                   | Adds                                                                                                                                                                                                                         |
| ------- | ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Base    | none                                                    | everything public Android APIs can read                                                                                                                                                                                      |
| ADB     | two grants from a computer, once                        | `dumpsys` checks: special app access, Smart Lock, background camera, microphone and location use, Wi-Fi privacy, hotspot security, call forwarding                                                                           |
| Shizuku | *Coming soon* — temporarily disabled (`PRIVILEGED_TIERS_ENABLED = false`) | settings Android hides from apps: SELinux, SIM PIN, always-on VPN lockdown, passkey providers, mobile network encryption                                                                                                     |
| Root    | *Coming soon* — temporarily disabled (`PRIVILEGED_TIERS_ENABLED = false`) | computers authorized for ADB, Wi-Fi access points approved for wireless debugging, apps with root, root modules, ASLR, permissive SELinux domains, apps listening on the network, premium SMS access, Quick Share visibility |

**⋮ › Check catalog** shows which tiers are active and how to set up the rest. Shizuku and root run
only a fixed set of read-only commands, and root stays off until you turn it on.

**ADB tier setup** (not needed with Shizuku or root): turn on USB debugging, connect the phone to a
computer with `adb` (Arch: `android-tools`, Debian/Ubuntu: `adb`) and run:

```sh
adb shell pm grant com.khandal.kshield.app android.permission.DUMP
adb shell pm grant com.khandal.kshield.app android.permission.PACKAGE_USAGE_STATS
```

Tap Scan again, then turn USB debugging off. The grants survive reboots; `pm revoke` removes them.

## Using it

- **Score:** passed weight ÷ scored weight × 100 (critical 10, warning 5, notice 2, info 0). Any
  critical failure caps it at 40. Unknown, N/A and muted checks don't count.
- **Mute** a check you can't fix, such as a patch only the maker can ship.
- **Trust** an app that needs a lot of access on purpose, such as a watch app: it stays listed but
  stops counting for the access you reviewed in checks that support trust. Tap **Trust app** on an **Apps to review** card or
  open **Checks → Suspicious apps → Manage app trust**. You can also stop trusting an app there.
  Trust requires a matching signing identity, app revision and granted permissions. Older exceptions
  without reviewed evidence show as inactive under **⋮ › Trusted apps** until you trust them again.
- **Apps to review** groups findings by app. The **Suspicious** and **Risky** labels can appear
  together. Filter the list by either label in **Apps to review** or **Manage app trust**.
  See [scope and limits](docs/DESIGN.md#apps-to-review).
- **Reports & insights:** save or share as Markdown or JSON from the ⋮ menu. **Hide personal details** (on by
  default) hides IP addresses, DNS and proxy servers, trusted computers and Wi-Fi names. JSON keeps
  a fixed order, so `diff` compares two scans. The **Reports** tab also shows a local **Security
  insights** card with contextual posture and confidence scores, compounding risk correlations,
  attack surface paths, selectable security baselines (`Standard`, `Strict`, `High Security`,
  `Enterprise`), passive network exposure, and a read-only remediation queue (Assisted vs Guided).
- **Offline core engines:** pure-JVM libraries in `:core-model` and `:report` also cover app
  capability anomaly profiles, posture drift timelines, SHA-256 report integrity envelopes,
  offline `SHA256withECDSA` (P-256) signed threat-intel bundle verification, and safe declarative
  check predicates — all strictly read-only and zero-`INTERNET`.
- **Coming soon (v2):** optional static signed threat-intelligence feed (`latest.json`, plain `GET`
  only, zero data uploaded, zero API keys in the APK, verified with `SHA256withECDSA` P-256). See
  [docs/v2-intel-feed.md](docs/v2-intel-feed.md).
- **Scheduled scans** (Reports tab, off by default) run about daily or weekly and can notify you of
  what got worse or got fixed, including additional apps flagged at the same severity. Comparisons
  keep the last status, severity and private per-app tokens (`AndroidKeyStore`-backed `HmacSHA256`).
  If Android holds scans back to save battery, the card says so.

## Build

JDK 21 and Android SDK Platforms 37.0 and 37.1 (`platforms;android-37.0` and `platforms;android-37.1`).

```sh
./gradlew check          # unit tests, lint, and docs/CHECKS.md matching the code
./gradlew assembleDebug  # app/build/outputs/apk/debug/app-debug.apk
```

`assembleRelease` signs with `keystore.properties` (git-ignored) or `KSHIELD_*` environment
variables, and builds an unsigned APK without them, as F-Droid expects.

## More

- [docs/CHECKS.md](docs/CHECKS.md): every check and when it fails
- [docs/DESIGN.md](docs/DESIGN.md): how it works, and what Android allows
- [docs/ARCHITECTURE-DESIGN.md](docs/ARCHITECTURE-DESIGN.md): module layout and architecture overview
- [docs/UI-DESIGN-SYSTEM.md](docs/UI-DESIGN-SYSTEM.md): Hyperbox UI design tokens reference
- [docs/Testing.md](docs/Testing.md): 7-day primary-phone testing guide
- [docs/publish-to-googleplaystore.md](docs/publish-to-googleplaystore.md): Google Play Store publishing checklist
- [docs/v2-intel-feed.md](docs/v2-intel-feed.md): v2 static signed threat-intelligence feed (Coming soon)
- [docs/flaws.md](docs/flaws.md): internal audit findings and fix status
- [docs/RELEASING.md](docs/RELEASING.md): release process
- [CONTRIBUTING.md](CONTRIBUTING.md): report a wrong result, translate, add a check
- [SECURITY.md](SECURITY.md): report a vulnerability privately

## Credits and license

k.shield is GPL-3.0-or-later ([LICENSE](LICENSE)), by khandal ·
<https://khandal.tech/> · <https://github.com/rootwithkhandal> · [contact@khandal.tech](mailto:contact@khandal.tech).

Inspired by [github.com/capitan0n/droynis](https://github.com/capitan0n/droynis).
