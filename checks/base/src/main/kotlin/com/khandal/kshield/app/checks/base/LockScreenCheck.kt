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

class LockScreenCheck(private val keyguard: Keyguard) : Check {

    override val spec = CheckSpec(
        id = "ACCS-2001",
        category = Category.ACCESS_CONTROL,
        title = "Secure lock screen",
        severity = Severity.CRITICAL,
        explanation = "Without a PIN, pattern or password, anyone holding the device can use it, and " +
            "the encryption of your data is not tied to any secret you know. Biometrics and apps " +
            "that protect their keys with your screen lock depend on it too.",
        remediation = Remediation(
            text = "Set a PIN or password. A PIN of 6 or more digits or an alphanumeric password is " +
                "much stronger than a pattern.",
            settingsActions = listOf(SettingsActions.SET_NEW_PASSWORD, SettingsActions.SECURITY),
        ),
        failsWhen = "no PIN, pattern or password is set",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val secure = keyguard.isDeviceSecure()
        val evidence = listOf(
            secure.toEvidence("Device secure"),
            keyguard.passwordComplexity().toEvidence("Lock complexity") { it.name },
        )
        return secure.evaluate("Lock screen state", evidence) { isSecure ->
            if (isSecure) {
                Outcome.pass("A PIN, pattern or password is set", evidence)
            } else {
                Outcome.fail("No PIN, pattern or password is set", evidence)
            }
        }
    }
}
