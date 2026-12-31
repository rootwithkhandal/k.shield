# k.shield Architecture Design

Target Clean Architecture blueprint for **k.shield** (`com.khandal.kshield.app`).

## Principles

1. **Pure JVM first:** Domain models, check logic, scoring, correlation, graph analysis, baseline evaluation, and reporting live in pure Kotlin/JVM modules with zero Android SDK dependencies.
2. **Strict privilege isolation:** Only `:platform-android` touches framework APIs, Shizuku (`IShellService.aidl`), or root (`RootShell` / `RootConfigReader`). All privileged commands stay allowlisted and read-only.
3. **Zero `INTERNET` permission:** Enforced by `ci/check-permissions.sh` against `ci/release-permissions.txt`.
4. **Honest results:** Missing/ambiguous data produces `UNKNOWN` or `UNSUPPORTED`, never a false `PASS`.
5. **Single source of truth:** Shared constants and validators (`RootManagers`, `ShellValidation`) live in `:core-common` so checks and platform layers never drift.

## Module Layout

Gradle project paths remain flat in `settings.gradle.kts` while directories group modules by architectural layer:

```text
core/
  common/       (:core-common)      Pure JVM — canonical registries (RootManagers) & validation (ShellValidation)
  model/        (:core-model)       Pure JVM — Check, CheckSpec, Outcome, Reading, Tier, Grant, Scanner, AppReview
  report/       (:report)           Pure JVM — HardeningIndex, Verdict, Grade, PersonalDetails, JsonReport v2, MarkdownReport

checks/
  base/         (:checks-base)      Pure JVM — 87 Base-tier checks & probes
  adb/          (:checks-adb)       Pure JVM — 30 ADB-tier checks, dumpsys parsers, CatalogDocTest
  shizuku/      (:checks-shizuku)   Pure JVM — 10 Shizuku-tier checks & probes
  root/         (:checks-root)      Pure JVM — 15 Root-tier checks & probes

engine/
  risk/         (:engine-risk)      Pure JVM — Contextual risk scoring & cross-check correlation (Upgrade #1)
  graph/        (:engine-graph)     Pure JVM — Attack-surface exposure graph & attack paths (Upgrade #2)
  app-intel/    (:engine-app-intel) Pure JVM — App risk profiles & permission correlation (Upgrade #3)
  baseline/     (:engine-baseline)  Pure JVM — Security baselines & compliance evaluation (Upgrade #4)

platform/
  android/      (:platform-android) Android library — framework probes, ShellRouter, RoutedDumpsys, Shizuku, Root

app/            (:app)              Android application — Compose M3 UI organized by feature package
  src/main/kotlin/com/khandal/kshield/app/
    KShieldActivity.kt
    KShieldViewModel.kt
    SharedPlatform.kt
    AppIcon.kt, AppInfo.kt, AppTrust.kt, WhatsNew.kt
    history/                        ReportHistory, ReportHistoryStore, SavedReportExport
    schedule/                       ScheduledScans, ScheduledScanService, ScheduleSettings, ScanHistory, ScanSnapshot, ScanNotifier
    ui/                             Shared shell (KShieldApp, KShieldLogo, Components, Presentation, theme/)
    feature/
      dashboard/                    DashboardScreen
      checks/                       ChecksScreen, CheckDetailScreen, CheckSearch, CatalogScreen
      device/                       DeviceScreen, PrivilegeTiersCard, AccessSetup
      reports/                      ReportsScreen, ReportHistoryCard
      review/                       AppsToReviewScreen, TrustedAppsScreen, AppTrustActions
      info/                         AboutScreen, HelpScreen
```

## Layer Dependency Rules

```mermaid
flowchart TD
    app[":app"]
    platform[":platform-android"]
    eRisk[":engine-risk"]
    eGraph[":engine-graph"]
    eIntel[":engine-app-intel"]
    eBase[":engine-baseline"]
    cBase[":checks-base"]
    cAdb[":checks-adb"]
    cShiz[":checks-shizuku"]
    cRoot[":checks-root"]
    report[":report"]
    model[":core-model"]
    common[":core-common"]

    app --> platform
    app --> report
    app --> eRisk
    app --> eGraph
    app --> eIntel
    app --> eBase

    platform --> cBase
    platform --> cAdb
    platform --> cShiz
    platform --> cRoot
    platform --> common

    eRisk --> report
    eGraph --> model
    eIntel --> model
    eBase --> model

    cAdb --> cBase
    cShiz --> cBase
    cRoot --> cBase
    cBase --> model
    cBase --> common
    report --> model
```

- Pure JVM modules (`:core-*`, `:checks-*`, `:engine-*`, `:report`) MUST NEVER depend on `:platform-android`, `:app`, or Android SDK classes.
- Feature packages inside `:app` share `R.*`, `UiState`, `AppActions`, `Theme`, and shared `ui/` components. Once resources are split into a `:core-ui` / `:core-resources` module in a future pass with full JDK/AGP CI verification, each `feature/*` package can be extracted into its own Gradle module (`:feature-dashboard`, `:feature-checks`, `:feature-device`, `:feature-reports`, `:feature-review`, `:feature-info`) with zero logic changes.

## Structural Fixes Integrated

| Flaw ID | Fix Location | Change |
| --- | --- | --- |
| F-01 | `TelephonyReader.kt` | Gate `getActiveSubIdList` on `Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q` in `read()` |
| F-02 | `AndroidDumpsys.kt` | Try `AndroidDumpsys` first when own ADB grants held; fall back to `shells.active()` on `Permission Denial` |
| F-04 | `RootConfigReader.kt` | Disable `XmlPullParser.FEATURE_PROCESS_DOCDECL` in `tapjacking()` |
| F-05 | `core/common/.../ShellValidation.kt` | Single tightened `SETTINGS_KEY_REGEX` (`[a-z0-9][a-z0-9_.-]{0,99}`) used by `ShellService` and `RootShell` |
| F-08 | `core/common/.../RootManagers.kt` | Single canonical registry unifying `ROOT_APP_PACKAGES` and `MANAGER_APPS` (includes both Magisk Alpha & SukiSU Ultra) |
| F-10 | `core/common/.../ShellValidation.kt` | Exact AOSP `DUMPSYS_TIMEOUT_LINE` regex used by `readDumpsys()` |
| F-11 | `RootShell.kt` | Populate `configBatch` on first `CONFIG_BATCH_KEYS` call on API 30–33 (removes `lsposed`-first coupling) |
| F-12 | `ShizukuShell.kt` | Count down & clear `pending` latch under `lock` in `close()` |
