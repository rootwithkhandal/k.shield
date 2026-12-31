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

class TheftProtectionCheck(private val packages: PackageInventory) : Check {
    override val spec = CheckSpec(
        id = "ACCS-2021",
        category = Category.ACCESS_CONTROL,
        title = "Google theft protection",
        severity = Severity.INFO,
        explanation = "On supported devices, Theft Detection Lock can lock the screen when it detects a snatch. " +
            "Offline Device Lock can lock an unlocked phone after it loses connectivity. Google Play services " +
            "manages these switches, which k.shield cannot currently verify.",
        remediation = Remediation(
            "Open Settings › Google › All services › Theft protection and check Theft Detection Lock and Offline Device Lock.",
        ),
        minSdk = 29,
        failsWhen = "never (theft protection settings cannot currently be verified)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val installed = packages.installedApps()
        return installed.evaluate("The app inventory", listOf(installed.toEvidence("Visible apps") { it.size.toString() })) { apps ->
            val provider = apps.firstOrNull { it.packageName == "com.google.android.gms" }
            val state = when {
                provider == null -> "not found in this profile"
                !provider.isEnabled -> "disabled in this profile"
                else -> "enabled in this profile"
            }
            val evidence = listOf(Evidence("Google Play services", state, installed.source))
            if (provider?.isEnabled == true) {
                Outcome.unknown("Theft protection settings could not be verified", evidence)
            } else {
                Outcome.unsupported("Google Play services is unavailable in this profile", evidence)
            }
        }
    }
}
