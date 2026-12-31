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

class SecureNfcCheck(private val radios: RadioProbe) : Check {

    override val spec = CheckSpec(
        id = "NETW-3011",
        category = Category.NETWORK,
        title = "Secure NFC",
        severity = Severity.NOTICE,
        explanation = "With NFC on, a locked phone still answers card readers held close to it: transit " +
            "cards and some payment apps work without unlocking. Requiring an unlock for NFC (Secure NFC) " +
            "keeps payments and transit cards for when the phone is unlocked, so someone who holds a reader " +
            "to your pocket, or takes the phone, can't use them.",
        remediation = Remediation(
            text = "Open Settings › Connected devices › Connection preferences › NFC and turn on \"Require " +
                "device unlock for NFC\" (\"Secure NFC\" on older Android). If you don't use NFC, turn it off.",
            settingsActions = listOf(SettingsActions.NFC),
            highlightKey = "nfc_secure_settings",
        ),
        // NfcAdapter.isSecureNfcSupported() and isSecureNfcEnabled() arrived in Android 10.
        minSdk = 29,
        failsWhen = "NFC is on and works while the phone is locked",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val enabled = radios.nfcEnabled()
        val secure = radios.secureNfcEnabled()
        val evidence = listOf(
            enabled.toEvidence("NFC enabled"),
            secure.toEvidence("Requires unlock for NFC"),
        )
        return enabled.evaluate("NFC", evidence) { on ->
            if (!on) return@evaluate Outcome.pass("NFC is off", evidence)
            secure.evaluate("The Secure NFC setting", evidence) { required ->
                if (required) {
                    Outcome.pass("NFC works only while the phone is unlocked", evidence)
                } else {
                    Outcome.fail("NFC is on and works while the phone is locked", evidence)
                }
            }
        }
    }
}
