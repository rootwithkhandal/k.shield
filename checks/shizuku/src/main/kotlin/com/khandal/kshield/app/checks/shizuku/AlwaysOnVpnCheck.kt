package com.khandal.kshield.app.checks.shizuku

import com.khandal.kshield.app.checks.base.NOT_SET
import com.khandal.kshield.app.checks.base.PackageInventory
import com.khandal.kshield.app.checks.base.SwitchState
import com.khandal.kshield.app.checks.base.SystemSettings
import com.khandal.kshield.app.checks.base.joinNames
import com.khandal.kshield.app.checks.base.settingEvidence
import com.khandal.kshield.app.checks.base.switchState
import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Evidence
import com.khandal.kshield.app.core.Grant
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.SettingsActions
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.evaluate
import com.khandal.kshield.app.core.toEvidence

class AlwaysOnVpnCheck(
    private val settings: SystemSettings,
    private val packages: PackageInventory,
) : Check {

    override val spec = CheckSpec(
        id = "NETW-3201",
        category = Category.NETWORK,
        title = "Always-on VPN lockdown",
        severity = Severity.NOTICE,
        explanation = "An always-on VPN starts with the phone and stays connected. Only with \"Block " +
            "connections without VPN\" does traffic also stop while the VPN is down or reconnecting; " +
            "without it, apps can use the normal network. A device or profile owner can exempt selected " +
            "apps from lockdown. k.shield reads the switch and configured app exceptions for this profile.",
        remediation = Remediation(
            text = "If you use an always-on VPN, open Settings › Network & internet › VPN, tap the gear " +
                "next to it, and turn on \"Block connections without VPN\". On a managed profile, ask its " +
                "administrator to review any VPN exceptions.",
            settingsActions = listOf(SettingsActions.VPN),
        ),
        requires = setOf(Grant.SHIZUKU),
        failsWhen = "lockdown is off for an always-on VPN, or installed apps are exempt from lockdown",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val app = settings.secure(ALWAYS_ON_VPN_APP)
        val lockdown = settings.secure(ALWAYS_ON_VPN_LOCKDOWN)
        val evidence = listOf(
            app.toEvidence(ALWAYS_ON_VPN_APP) { pkg -> pkg?.let { "${packages.label(it)} ($it)" } ?: NOT_SET },
            lockdown.settingEvidence(ALWAYS_ON_VPN_LOCKDOWN),
        )
        return app.evaluate("The always-on VPN app", evidence) { pkg ->
            if (pkg.isNullOrBlank()) return@evaluate Outcome.pass("No always-on VPN is set", evidence)
            val name = packages.label(pkg.trim())
            lockdown.evaluate("The VPN lockdown switch", evidence) { raw ->
                when (switchState(raw)) {
                    SwitchState.ON -> lockdownExceptions(context, pkg.trim(), name, evidence)
                    // Android treats an unset switch as off.
                    SwitchState.OFF, SwitchState.UNSET ->
                        Outcome.fail("$name is always on without lockdown. Apps can connect while the VPN is down.", evidence)
                    SwitchState.UNEXPECTED -> Outcome.unknown("Unexpected value \"$raw\" for $ALWAYS_ON_VPN_LOCKDOWN", evidence)
                }
            }
        }
    }

    private fun lockdownExceptions(
        context: ScanContext,
        vpnPackage: String,
        name: String,
        evidence: List<Evidence>,
    ): Outcome {
        if (context.sdkInt < 29) return Outcome.pass("$name is always on with lockdown enabled", evidence)
        val read = settings.secure(ALWAYS_ON_VPN_LOCKDOWN_ALLOWLIST)
        if (read !is Reading.Value) {
            return Outcome.unknown(
                "$name has lockdown enabled; app exceptions could not be read",
                evidence + read.toEvidence("VPN lockdown exceptions"),
            )
        }
        val allowed = read.value.orEmpty().trim()
        val exceptions = if (allowed.isEmpty()) emptySet() else allowed.split(',').map(String::trim).toSortedSet()
        if (exceptions.any { !PACKAGE.matches(it) }) {
            return Outcome.unknown(
                "$name has lockdown enabled; app exceptions were not recognized",
                evidence + Evidence("VPN lockdown exceptions", null, read.source, note = "unexpected setting format"),
            )
        }
        if (exceptions.isEmpty()) {
            return Outcome.pass(
                "$name is always on with lockdown enabled and no configured app exceptions",
                evidence + Evidence("VPN lockdown exceptions", "none", read.source),
            )
        }

        val configured = exceptions.map { pkg ->
            Evidence("Configured VPN lockdown exception", "${packages.label(pkg)} ($pkg)", read.source, packageName = pkg)
        }
        val inventory = packages.installedApps()
        val rows = evidence + configured
        if (inventory !is Reading.Value) {
            return Outcome.unknown(
                "$name has lockdown exceptions; could not verify which apps are installed",
                rows + inventory.toEvidence("Installed apps") { it.size.toString() },
            )
        }
        val installed = inventory.value.mapTo(hashSetOf()) { it.packageName }
        val exempt = exceptions.filter { it != vpnPackage && (it in installed || it == context.appPackage) }
        return if (exempt.isEmpty()) {
            Outcome.pass("$name has lockdown enabled; no other installed apps are exempt", rows)
        } else {
            Outcome.fail(
                "$name has lockdown enabled. Exempt apps: ${exempt.map(packages::label).joinNames()}",
                rows,
            )
        }
    }

    companion object {
        /** `Settings.Secure.ALWAYS_ON_VPN_APP`: hidden, and not readable by apps (Android 17). */
        const val ALWAYS_ON_VPN_APP = "always_on_vpn_app"

        /** `Settings.Secure.ALWAYS_ON_VPN_LOCKDOWN`: hidden, but `@Readable` (Android 17). */
        const val ALWAYS_ON_VPN_LOCKDOWN = "always_on_vpn_lockdown"

        /** Hidden platform setting backed by the Android 10+ device-policy lockdown allowlist. */
        const val ALWAYS_ON_VPN_LOCKDOWN_ALLOWLIST = "always_on_vpn_lockdown_whitelist"
        private val PACKAGE = Regex("""[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*""")
    }
}
