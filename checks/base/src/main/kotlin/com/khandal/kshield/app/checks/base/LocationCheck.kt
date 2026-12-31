package com.khandal.kshield.app.checks.base

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.SettingsActions
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.evaluate
import com.khandal.kshield.app.core.toEvidence

class LocationCheck(private val radios: RadioProbe) : Check {

    override val spec = CheckSpec(
        id = "NETW-3008",
        category = Category.NETWORK,
        title = "Location",
        severity = Severity.NOTICE,
        explanation = "With Location on, every app you allowed can see where you are, and the phone's " +
            "location services may keep collecting Wi-Fi and cell data in the background. Turning it off " +
            "when you don't need it is the simplest way to stop being tracked.",
        remediation = Remediation(
            text = "Turn Location off in Quick Settings when you don't need it. Under Settings › Location › " +
                "App location permissions, keep \"Allow all the time\" only for apps that really need it.",
            settingsActions = listOf(SettingsActions.LOCATION),
        ),
        failsWhen = "Location is on",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val location = radios.locationEnabled()
        val evidence = listOf(location.toEvidence("Location") { if (it) "on" else "off" })
        return location.evaluate("Location", evidence) { on ->
            if (on) Outcome.fail("Location is on", evidence) else Outcome.pass("Location is off", evidence)
        }
    }
}
