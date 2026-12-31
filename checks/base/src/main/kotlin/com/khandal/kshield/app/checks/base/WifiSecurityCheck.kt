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

class WifiSecurityCheck(private val network: NetworkProbe) : Check {

    override val spec = CheckSpec(
        id = "NETW-3005",
        category = Category.NETWORK,
        title = "Wi-Fi security",
        severity = Severity.WARNING,
        explanation = "On an open or WEP Wi-Fi network anyone in range can record the traffic and set up a " +
            "look-alike network. HTTPS still protects page contents, but plain DNS lookups and badly " +
            "written apps leak.",
        remediation = Remediation(
            text = "Avoid open and WEP networks or use a VPN on them, and forget saved open networks so the " +
                "phone does not rejoin them by itself.",
            settingsActions = listOf(SettingsActions.WIFI),
        ),
        // The security type of the connected network is public API from Android 12.
        minSdk = 31,
        failsWhen = "the phone is on an open or WEP Wi-Fi network",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val snapshot = network.activeNetwork()
        val evidence = networkEvidence(snapshot)
        return snapshot.evaluate("Network state", evidence) { net ->
            when {
                net == null -> Outcome.unknown("No active network to inspect", evidence)
                net.usesVpn && net.transports.all { it == Transport.VPN || it == Transport.OTHER } ->
                    Outcome.unknown("VPN active. The underlying network type was not reported", evidence)
                Transport.WIFI !in net.transports -> Outcome.unsupported("Not connected to Wi-Fi right now", evidence)
                else -> when (val security = net.wifiSecurity) {
                    null, WifiSecurity.UNKNOWN ->
                        Outcome.unknown("The platform did not report the Wi-Fi security type", evidence)
                    WifiSecurity.OPEN -> Outcome.fail("Connected to an open Wi-Fi network without encryption", evidence)
                    WifiSecurity.WEP -> Outcome.fail("Connected to a Wi-Fi network with broken WEP encryption", evidence)
                    WifiSecurity.OWE -> Outcome.pass("Wi-Fi is encrypted (Enhanced Open), though anyone may join", evidence)
                    else -> Outcome.pass("Wi-Fi is encrypted: ${security.label}", evidence)
                }
            }
        }
    }
}
