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

class VpnCheck(private val network: NetworkProbe) : Check {

    override val spec = CheckSpec(
        id = "NETW-3002",
        category = Category.NETWORK,
        title = "VPN",
        severity = Severity.INFO,
        explanation = "Android reports whether this app's active network uses a VPN. Some VPN apps filter " +
            "traffic locally. This check cannot verify encryption or which other apps use the VPN.",
        remediation = Remediation(
            text = "Use a trustworthy VPN, especially on public Wi-Fi. Under Settings › Network & internet " +
                "› VPN you can also turn on \"Always-on VPN\" and \"Block connections without VPN\".",
            settingsActions = listOf(SettingsActions.VPN),
        ),
        failsWhen = "no VPN is active",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val snapshot = network.activeNetwork()
        val evidence = networkEvidence(snapshot)
        return snapshot.evaluate("Network state", evidence) { net ->
            when {
                net == null -> Outcome.unknown("No active network to inspect", evidence)
                net.usesVpn -> Outcome.pass("A VPN is active for k.shield", evidence)
                else -> Outcome.fail("No VPN is active", evidence)
            }
        }
    }
}
