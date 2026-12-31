package com.khandal.kshield.app.checks.base

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Evidence
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.toEvidence
import kotlin.time.Duration.Companion.seconds

class LocalNetworkCheck(private val permissions: PermissionProbe, private val packages: PackageInventory) : Check {
    override val spec = CheckSpec(
        id = "APPS-4029",
        category = Category.PRIVACY,
        title = "Older apps with local network access",
        severity = Severity.INFO,
        explanation = "Android 17 can grant local network access automatically to apps targeting Android 16 or earlier " +
            "that have Internet access. These apps may reach devices such as printers on your Wi-Fi. " +
            "This check lists user apps with both grants. Actual connections and past prompts are unknown.",
        remediation = Remediation("Review apps that have no reason to contact nearby devices. Check for app updates and review Nearby devices in App info."),
        minSdk = 37,
        timeout = 15.seconds,
        failsWhen = "never (lists user apps targeting API 36 or lower with Internet and local network grants)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val installed = packages.installedApps()
        val grants = permissions.holders(setOf(CleartextAppsCheck.INTERNET, LOCAL_NETWORK))
        if (installed !is Reading.Value || grants !is Reading.Value) {
            return Outcome.unknown("Could not verify local network access", listOf(
                installed.toEvidence("Installed apps") { it.size.toString() },
                grants.toEvidence("Apps with network grants") { it.size.toString() },
            ))
        }
        val rows = installed.value.sortedBy { it.packageName }.mapNotNull { app ->
            if (app.isSystem || app.targetSdk >= 37) return@mapNotNull null
            val held = grants.value[app.packageName].orEmpty()
            if (CleartextAppsCheck.INTERNET !in held || LOCAL_NETWORK !in held) return@mapNotNull null
            Evidence("Local network access", packages.label(app.packageName), grants.source,
                note = "Targets API ${app.targetSdk}. INTERNET and ACCESS_LOCAL_NETWORK granted",
                packageName = app.packageName)
        }
        val total = Evidence("Older user apps with local network access", rows.size.toString(), grants.source)
        return Outcome.pass("User apps targeting API 36 or lower with local network access: ${rows.size}", listOf(total) + rows)
    }

    private companion object {
        const val LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK"
    }
}
