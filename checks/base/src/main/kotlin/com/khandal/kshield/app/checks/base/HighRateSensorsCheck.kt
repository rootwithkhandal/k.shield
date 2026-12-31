package com.khandal.kshield.app.checks.base

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Evidence
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.evaluate
import com.khandal.kshield.app.core.toEvidence
import kotlin.time.Duration.Companion.seconds

class HighRateSensorsCheck(private val permissions: PermissionProbe, private val packages: PackageInventory) : Check {
    override val spec = CheckSpec(
        id = "APPS-4028",
        category = Category.PRIVACY,
        title = "Apps requesting high-rate motion sensor access",
        severity = Severity.INFO,
        explanation = "Android 12 limits how often apps targeting Android 12 or later can sample motion and position " +
            "sensors such as the gyroscope and accelerometer. Apps can request higher rates without a prompt. " +
            "This list shows requests only. Apps can still read sensors at ordinary rates without this permission.",
        remediation = Remediation("Check whether each app needs precise motion data, for example for games or motion tracking."),
        minSdk = 31,
        timeout = 15.seconds,
        failsWhen = "never (lists requests for high sampling rates on motion and position sensors)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val permission = "android.permission.HIGH_SAMPLING_RATE_SENSORS"
        val read = permissions.requesters(setOf(permission))
        val total = read.toEvidence("Apps requesting high sampling rates") { it.size.toString() }
        return read.evaluate("Sensor permission declarations", listOf(total)) { requests ->
            val rows = requests.keys.sorted().map { name ->
                Evidence("High sampling rate", packages.label(name), read.source, note = permission, packageName = name)
            }
            Outcome.pass("Apps requesting high-rate sensor access in this profile: ${rows.size}", listOf(total) + rows)
        }
    }
}
