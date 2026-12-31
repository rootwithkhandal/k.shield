package com.khandal.kshield.app.checks.base

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.SettingsActions
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.evaluate
import com.khandal.kshield.app.core.toEvidence

class LockStrengthCheck(private val keyguard: Keyguard) : Check {

    override val spec = CheckSpec(
        id = "ACCS-2007",
        category = Category.ACCESS_CONTROL,
        title = "Screen lock strength",
        severity = Severity.NOTICE,
        explanation = "A pattern can be read from smudges on the screen or by watching over your shoulder, " +
            "and a PIN such as 1234 or 1111 is among the first anyone tries. Android rates the screen lock " +
            "low, medium or high without revealing it: low means a pattern, or a PIN with repeated or " +
            "ordered digits.",
        remediation = Remediation(
            text = "Change the screen lock to a PIN of 6 or more digits without repeated or ordered digits, " +
                "or to a password (Settings › Security › Screen lock).",
            settingsActions = listOf(SettingsActions.SET_NEW_PASSWORD, SettingsActions.SECURITY),
        ),
        // DevicePolicyManager.getPasswordComplexity() exists from Android 10.
        minSdk = 29,
        failsWhen = "the screen lock is a pattern or a PIN with repeated or ordered digits",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val secure = keyguard.isDeviceSecure()
        val complexity = keyguard.passwordComplexity()
        val evidence = listOf(
            secure.toEvidence("Device secure"),
            complexity.toEvidence("Lock complexity") { it.name },
        )
        if (secure is Reading.Value && !secure.value) {
            return Outcome.unsupported("No screen lock is set; Secure lock screen (ACCS-2001) covers that", evidence)
        }
        return complexity.evaluate("Screen lock strength", evidence) { level ->
            when (level) {
                PasswordComplexity.LOW -> Outcome.fail("The screen lock is a pattern or a simple PIN", evidence)
                PasswordComplexity.MEDIUM -> Outcome.pass("The screen lock is of medium strength", evidence)
                PasswordComplexity.HIGH -> Outcome.pass("The screen lock is strong", evidence)
                // A lock is set, or unknown, yet Android reports none: nothing to rely on.
                PasswordComplexity.NONE -> Outcome.unknown("Android reports no screen lock strength", evidence)
            }
        }
    }
}
