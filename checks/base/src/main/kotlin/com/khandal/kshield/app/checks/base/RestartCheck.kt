package com.khandal.kshield.app.checks.base

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.evaluate
import com.khandal.kshield.app.core.toEvidence
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days

class RestartCheck(private val uptime: UptimeProbe) : Check {

    override val spec = CheckSpec(
        id = "INTG-1080",
        category = Category.DEVICE_INTEGRITY,
        title = "Time since restart",
        severity = Severity.NOTICE,
        explanation = "After a restart, Android keeps the keys to your files out of memory until you first " +
            "unlock the phone: the state phone-cracking tools find hardest. From then on the keys stay in " +
            "memory, even while the screen is locked, until the next restart. A restart also removes spyware " +
            "that lives only in memory, as many zero-click exploits do, and finishes updates that wait for " +
            "one. The NSA's mobile device guidance advises restarting once a week.",
        remediation = Remediation(
            text = "Restart the phone: hold the power button (with volume up on some phones) and tap Restart. " +
                "Once a week is enough. GrapheneOS can also restart by itself after the phone stays locked " +
                "for a while (Auto reboot).",
        ),
        failsWhen = "the phone hasn't restarted for more than 7 days",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val reading = uptime.sinceBoot()
        val evidence = listOf(reading.toEvidence("Time since restart") { roughly(it) })
        return reading.evaluate("The time since the last restart", evidence) { up ->
            when {
                up.isNegative() -> Outcome.unknown("The time since the last restart is not plausible ($up)", evidence)
                up > LIMIT -> Outcome.fail("The phone hasn't restarted for ${roughly(up)}", evidence)
                else -> Outcome.pass("The phone restarted ${roughly(up)} ago", evidence)
            }
        }
    }

    companion object {
        val LIMIT: Duration = 7.days
    }
}
