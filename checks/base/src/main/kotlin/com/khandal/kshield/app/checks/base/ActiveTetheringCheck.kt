package com.khandal.kshield.app.checks.base

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Grant
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.SettingsActions
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.evaluate
import com.khandal.kshield.app.core.toEvidence
import kotlin.time.Duration.Companion.seconds

fun interface TetheringProbe {
    suspend fun active(canDump: Boolean): Reading<Set<String>>
}

class ActiveTetheringCheck(private val probe: TetheringProbe) : Check {
    override val spec = CheckSpec(
        id = "NETW-3013",
        category = Category.NETWORK,
        title = "Active tethering",
        severity = Severity.INFO,
        explanation = "Shows how this phone is currently offering to share its internet connection. " +
            "Sharing can be active even when no client is connected. Android 16 and later can report " +
            "this directly. Earlier versions need the ADB tier and a readable tethering service.",
        remediation = Remediation("Open Hotspot & tethering to stop sharing when you are finished.",
            settingsActions = listOf(SettingsActions.TETHERING, SettingsActions.NETWORK)),
        timeout = 20.seconds,
        failsWhen = "the phone is sharing a connection (information only)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val result = probe.active(context.capabilities.has(Grant.DUMP))
        val evidence = listOf(result.toEvidence("Tethering") { it.sorted().joinToString().ifEmpty { "off" } })
        return result.evaluate("Active tethering", evidence) {
            if (it.isEmpty()) Outcome.pass("Tethering is off", evidence)
            else Outcome.fail("Tethering is active over ${it.sorted().joinToString()}", evidence)
        }
    }
}
