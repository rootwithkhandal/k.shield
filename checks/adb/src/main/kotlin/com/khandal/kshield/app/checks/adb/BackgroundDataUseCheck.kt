package com.khandal.kshield.app.checks.adb

import com.khandal.kshield.app.checks.adb.BackgroundSensorUseCheck.Companion.FOREGROUND
import com.khandal.kshield.app.checks.adb.BackgroundSensorUseCheck.Companion.BACKGROUND
import com.khandal.kshield.app.checks.adb.BackgroundSensorUseCheck.Companion.describeState
import com.khandal.kshield.app.checks.adb.BackgroundSensorUseCheck.Companion.describe
import com.khandal.kshield.app.checks.base.AppOrigin
import com.khandal.kshield.app.checks.base.DefaultAppsProbe
import com.khandal.kshield.app.checks.base.PackageInventory
import com.khandal.kshield.app.checks.base.count
import com.khandal.kshield.app.checks.base.joinNames
import com.khandal.kshield.app.checks.base.onlyTrusted
import com.khandal.kshield.app.checks.base.originOf
import com.khandal.kshield.app.checks.base.splitTrusted
import com.khandal.kshield.app.checks.base.trustOf
import com.khandal.kshield.app.checks.base.withTrustNote
import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Evidence
import com.khandal.kshield.app.core.Grant
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.SettingsActions
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.toEvidence
import kotlin.time.Duration.Companion.seconds

/**
 * User apps that read SMS, the call log or contacts, or received SMS, while the user wasn't using
 * them, from the same app-ops history as SUSP-5102. The default SMS and phone apps are left out
 * for what their role needs when they came with the phone or from a known app store.
 */
class BackgroundDataUseCheck(
    private val dumpsys: Dumpsys,
    private val packages: PackageInventory,
    private val defaults: DefaultAppsProbe,
) : Check {

    override val spec = CheckSpec(
        id = "SUSP-5104",
        category = Category.SUSPICIOUS_APPS,
        title = "Background SMS, call log and contacts use",
        severity = Severity.NOTICE,
        explanation = "Lists historical AppOps SMS, call log and contacts access or SMS receipt records of user apps " +
            "classified as background by their recorded UID state within the last ${WINDOW.inWholeDays} days. " +
            "This classification does not establish covert access, current activity, or whether the user was interacting with the app. " +
            "Default SMS and phone apps from a known store or the system are left out for what their role needs. " +
            "Android may retain only part of this history; a clean result does not prove no access occurred.",
        remediation = Remediation(
            text = "Open Settings › Apps › the app › Permissions and remove SMS, Call logs and Contacts from apps " +
                "that don't need them. Uninstall apps you don't recognize.",
            settingsActions = listOf(SettingsActions.PRIVACY, SettingsActions.APPS),
        ),
        // The "Access: [state-flags]" format exists from Android 10; older output is not parsed.
        minSdk = 29,
        requires = setOf(Grant.DUMP, Grant.PACKAGE_USAGE_STATS),
        timeout = 15.seconds,
        failsWhen = "available AppOps records contain SMS, call log or contacts access or SMS receipt by a user app in a background-classified UID state within the last " +
            "7 days (warning when it came from outside an app store)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val dump = when (val reading = dumpsys.dump(BackgroundSensorUseCheck.SERVICE)) {
            is Reading.Value -> reading
            is Reading.Unsupported -> return Outcome.unsupported(
                "The app-ops service is not available (${reading.reason})",
                listOf(reading.toEvidence("App-op history")),
            )
            is Reading.Unavailable -> return Outcome.unknown(
                "App-op history could not be read (${reading.reason})",
                listOf(reading.toEvidence("App-op history")),
            )
        }
        val source = dump.source
        val parsed = when (val result = AppOpsDump.parse(dump.value)) {
            is AppOpsDump.Result.Failed -> return Outcome.unknown(
                "App-op history is in a format k.shield doesn't recognize (${result.reason})",
                listOf(Evidence("App-op history", null, source, note = result.reason)),
            )
            is AppOpsDump.Result.Parsed -> result
        }

        val relevant = parsed.accesses.filter { it.op in OPS && it.ago <= WINDOW }
        val hits = relevant.filter { it.uidState in BACKGROUND }
        val unclassified = relevant.filter { it.uidState !in FOREGROUND && it.uidState !in BACKGROUND }
        val checked = Evidence(
            "Records read",
            "${count(parsed.accesses.size, "access record")} from ${count(parsed.packages, "app")}",
            source,
            note = "Historical AppOps state at attribution; not a live access test",
        )
        // A state that this Android version or OEM emits but we cannot classify is not proof
        // of background access. A confirmed match may still fail; otherwise keep the uncertainty.
        if (hits.isEmpty() && unclassified.isEmpty()) return Outcome.pass(NONE, listOf(checked))

        val apps = when (val installed = packages.installedApps()) {
            is Reading.Value -> installed.value.associateBy { it.packageName }
            else -> return Outcome.unknown(
                "Relevant AppOps personal-data records found, but the app list could not be read",
                listOf(checked, installed.toEvidence("Installed apps") { "${it.size} apps" }),
            )
        }
        val smsApp = (defaults.smsApp() as? Reading.Value)?.value
        val phoneApp = (defaults.phoneApp() as? Reading.Value)?.value

        // Count role holders when their installer is outside a store or could not be verified.
        fun explained(pkg: String, data: Data): Boolean =
            ((pkg == smsApp && data in SMS_ROLE) || (pkg == phoneApp && data in PHONE_ROLE)) &&
                originOf(pkg, apps) in setOf(AppOrigin.STORE, AppOrigin.PREINSTALLED)

        val uncertainRecords = unclassified.filter { apps[it.packageName]?.isSystem != true }
            .filterNot { explained(it.packageName, OPS.getValue(it.op)) }
        val uncertain = uncertainRecords.isNotEmpty()
        val uncertainEvidence = uncertainRecords.map { access ->
            Evidence("Unclassified UID state", access.packageName, source,
                note = "${access.op}; " + describeState(access.uidState) + "; recorded " + describe(access.ago),
                packageName = access.packageName)
        }.distinct()
        val observed = listOf(checked) + uncertainEvidence
        fun noConfirmedAccess(summary: String, evidence: List<Evidence> = observed): Outcome =
            if (uncertain) Outcome.unknown("Some relevant AppOps records have an unclassified UID state", evidence)
            else Outcome.pass(summary, evidence)

        // Unknown packages (another user's apps, for example) count as user-installed: never hide them.
        val userHits = hits.filter { apps[it.packageName]?.isSystem != true }
            .filterNot { explained(it.packageName, OPS.getValue(it.op)) }
        if (userHits.isEmpty()) {
            return noConfirmedAccess(if (hits.isEmpty()) NONE else "Available AppOps records matched only system apps and expected SMS and phone app activity", observed)
        }

        val all = userHits
            .groupBy { it.packageName to OPS.getValue(it.op) }
            .map { (key, accesses) -> key to accesses.minBy { it.ago } }
            .sortedWith(compareBy({ it.first.second.ordinal }, { it.second.ago }))
        val (trusted, latest) = context.splitTrusted(all) { it.first.first }
        val evidence = observed + all.map { (key, access) ->
            val (pkg, data) = key
            val isTrusted = trusted.any { it.first == key }
            val state = describeState(access.uidState)
            Evidence(
                data.label,
                "${packages.label(pkg)} ($pkg)",
                source,
                note = withTrustNote("${PHRASES.getValue(access.op)} recorded ${describe(access.ago)}; $state", isTrusted),
                packageName = pkg,
                trust = trustOf(counted = true, trusted = isTrusted),
            )
        }
        if (latest.isEmpty()) {
            return noConfirmedAccess(
                onlyTrusted("have SMS, call log or contacts access records classified as background", trusted.map { packages.label(it.first.first) }),
                evidence,
            )
        }
        val names = latest.map { it.first.first }.distinct()
        val kinds = latest.map { it.first.second }.distinct().sortedBy { it.ordinal }
        return Outcome.fail(
            "AppOps recorded background-classified ${kinds.joinToString(" and ") { it.label }} access for ${count(names.size, "app")}: " +
                names.map { packages.label(it) }.joinNames(),
            evidence,
            escalation = Severity.WARNING.takeIf { names.any { originOf(it, apps) == AppOrigin.SIDELOADED } },
        )
    }

    internal enum class Data(val label: String, val noun: String) {
        SMS("SMS", "SMS"),
        CALL_LOG("Call log", "the call log"),
        CONTACTS("Contacts", "contacts"),
    }

    internal companion object {
        val WINDOW = BackgroundSensorUseCheck.WINDOW

        const val NONE = "No matching background SMS, call log or contacts use in available AppOps records within the last 7 days"

        /** App-ops as dumpsys names them. RECEIVE_SMS is noted when an SMS is delivered to the app. */
        val OPS = mapOf(
            "READ_SMS" to Data.SMS,
            "RECEIVE_SMS" to Data.SMS,
            "READ_CALL_LOG" to Data.CALL_LOG,
            "READ_CONTACTS" to Data.CONTACTS,
        )

        /** What each op means, for the evidence: "received an SMS 3 h ago, in the background". */
        val PHRASES = mapOf(
            "READ_SMS" to "read SMS",
            "RECEIVE_SMS" to "received an SMS",
            "READ_CALL_LOG" to "read the call log",
            "READ_CONTACTS" to "read contacts",
        )

        /** The default SMS app reads messages and shows senders' names; the phone app, calls and callers. */
        val SMS_ROLE = setOf(Data.SMS, Data.CONTACTS)
        val PHONE_ROLE = setOf(Data.CALL_LOG, Data.CONTACTS)
    }
}
