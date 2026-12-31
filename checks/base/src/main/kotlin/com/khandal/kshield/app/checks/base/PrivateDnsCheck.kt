package com.khandal.kshield.app.checks.base

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Evidence
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.SettingsActions
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.evaluate
import com.khandal.kshield.app.core.toEvidence

class PrivateDnsCheck(private val network: NetworkProbe) : Check {

    override val spec = CheckSpec(
        id = "NETW-3001",
        category = Category.NETWORK,
        title = "Private DNS",
        severity = Severity.WARNING,
        explanation = "Android's Private DNS encrypts system DNS lookups. When it is off, the local network " +
            "may see those lookups. A VPN can provide its own DNS protection, which this check cannot verify.",
        remediation = Remediation(
            text = "Open Private DNS (Settings › Network & internet; the location varies by vendor), choose " +
                "\"Private DNS provider hostname\" and enter a privacy-respecting resolver such as " +
                "dns.quad9.net.",
            settingsActions = listOf(SettingsActions.NETWORK),
            highlightKey = "private_dns_settings",
        ),
        minSdk = 28,
        failsWhen = "Private DNS is inactive and no VPN is active",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val snapshot = network.activeNetwork()
        val evidence = networkEvidence(snapshot)
        return snapshot.evaluate("Network state", evidence) { net ->
            when {
                net == null -> Outcome.unknown("No active network to inspect", evidence)
                net.usesVpn && net.privateDnsActive != true ->
                    Outcome.unknown("VPN active. DNS protection could not be verified", evidence)
                net.privateDnsActive == null -> Outcome.unknown("The platform did not report Private DNS", evidence)
                net.privateDnsActive && net.privateDnsServer != null ->
                    Outcome.pass("Private DNS is active: ${net.privateDnsServer}", evidence)
                net.privateDnsActive -> Outcome.pass("Private DNS is active (automatic mode)", evidence)
                else -> Outcome.fail("Private DNS is inactive on the active network", evidence)
            }
        }
    }
}

/** The network facts every network check shows, so their evidence reads the same. */
internal fun networkEvidence(snapshot: Reading<NetworkSnapshot?>): List<Evidence> {
    val net = (snapshot as? Reading.Value)?.value
        ?: return listOf(snapshot.toEvidence("Active network") { "none (offline)" })
    val source = snapshot.source
    return listOf(
        Evidence("Transports", net.transports.joinToString { it.name }.ifEmpty { "unknown" }, source),
        Evidence("Private DNS active", net.privateDnsActive?.toString() ?: "not reported", source),
        // A Private DNS hostname can carry a personal profile ID (NextDNS and the like).
        Evidence(
            "Private DNS server",
            net.privateDnsServer ?: "none (off or automatic)",
            source,
            personal = net.privateDnsServer != null,
        ),
        Evidence("DNS servers", net.dnsServers.joinToString().ifEmpty { "none reported" }, source, personal = net.dnsServers.isNotEmpty()),
        Evidence("HTTP proxy", net.httpProxy ?: "none", source, personal = net.httpProxy != null),
    ) + if (Transport.WIFI in net.transports) {
        listOf(Evidence("Wi-Fi security", net.wifiSecurity?.label ?: "not reported", source))
    } else {
        emptyList()
    }
}
