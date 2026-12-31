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

class StorageEncryptionCheck(private val policy: DevicePolicy) : Check {

    override val spec = CheckSpec(
        id = "INTG-1020",
        category = Category.DEVICE_INTEGRITY,
        title = "Storage encryption",
        severity = Severity.CRITICAL,
        explanation = "Encryption keeps your data unreadable if the phone is lost, stolen or its storage " +
            "is copied. Every device that shipped with Android 10 or later must encrypt each user's data " +
            "with keys tied to the screen lock.",
        remediation = Remediation(
            text = "Set a PIN or password, since the encryption keys are tied to it. If storage is not " +
                "encrypted at all, the device or its firmware cannot protect data at rest: back up your " +
                "data and plan to replace it.",
            settingsActions = listOf(SettingsActions.SECURITY),
        ),
        failsWhen = "storage is unencrypted, or encrypted only with the default key",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val status = policy.encryptionStatus()
        val evidence = listOf(status.toEvidence("Encryption status") { it.name })
        return status.evaluate("Encryption status", evidence) { value ->
            when (value) {
                EncryptionStatus.ACTIVE_PER_USER ->
                    Outcome.pass("Storage is encrypted with per-user keys", evidence)
                EncryptionStatus.ACTIVE -> Outcome.pass("Storage is encrypted", evidence)
                EncryptionStatus.ACTIVE_DEFAULT_KEY ->
                    Outcome.fail("Storage is encrypted with a default key, not tied to your screen lock", evidence)
                EncryptionStatus.ACTIVATING -> Outcome.unknown("Encryption is still in progress", evidence)
                EncryptionStatus.INACTIVE -> Outcome.fail("Storage is not encrypted", evidence)
                EncryptionStatus.UNSUPPORTED -> Outcome.fail("This device does not support storage encryption", evidence)
            }
        }
    }
}
