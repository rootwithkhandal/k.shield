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

class NfcCheck(private val radios: RadioProbe) : Check {

    override val spec = CheckSpec(
        id = "NETW-3006",
        category = Category.NETWORK,
        title = "NFC",
        severity = Severity.INFO,
        explanation = "NFC talks to cards, payment terminals and tags held a few centimeters away. The short " +
            "range makes attacks rare, but switching it off when you do not pay by phone closes one more " +
            "way in.",
        remediation = Remediation(
            text = "Turn NFC off if you do not use contactless payments, transit cards or NFC tags.",
            settingsActions = listOf(SettingsActions.NFC),
            highlightKey = "toggle_nfc",
        ),
        failsWhen = "NFC is on",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val enabled = radios.nfcEnabled()
        val evidence = listOf(enabled.toEvidence("NFC enabled"))
        return enabled.evaluate("NFC", evidence) { on ->
            if (on) Outcome.fail("NFC is on", evidence) else Outcome.pass("NFC is off", evidence)
        }
    }
}
