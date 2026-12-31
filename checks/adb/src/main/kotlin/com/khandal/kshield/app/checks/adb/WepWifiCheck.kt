package com.khandal.kshield.app.checks.adb

import com.khandal.kshield.app.checks.base.count
import com.khandal.kshield.app.checks.base.joinNames
import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Evidence
import com.khandal.kshield.app.core.Grant
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.SettingsActions
import com.khandal.kshield.app.core.Severity
import kotlin.time.Duration.Companion.seconds

/**
 * Saved networks that use WEP, read from the same `dumpsys wifi` section as [OpenWifiCheck] by
 * [SavedNetworksDump]: an enabled security type 1 (`WifiConfiguration.SECURITY_TYPE_WEP`).
 *
 * NETW-3102 counts a WEP network only while it joins by itself; this one counts it either way,
 * because the weakness is in the encryption, not in who starts the connection. WPA with TKIP is
 * just as dated, but a saved network doesn't say which cipher its access point uses: WPA and WPA2
 * share one security type (2, PSK), and the cipher lists in the dump are what the phone would
 * accept, not what the network offers. So TKIP is not judged here.
 */
class WepWifiCheck(private val dumpsys: Dumpsys) : Check {

    override val spec = CheckSpec(
        id = "NETW-3105",
        category = Category.NETWORK,
        title = "Saved Wi-Fi networks with broken encryption",
        severity = Severity.NOTICE,
        explanation = "WEP, the Wi-Fi encryption of the early 2000s, can be broken in minutes with free " +
            "tools: anyone in range can recover the key, read the traffic and join the network. A saved " +
            "WEP network is as exposed as an open one, whether the phone joins it by itself or you tap " +
            "it. k.shield can't tell WPA with the outdated TKIP cipher from WPA2: saved networks don't " +
            "record it. Android keeps the saved networks in its Wi-Fi service, which only the ADB, " +
            "Shizuku or root tier can read.",
        remediation = Remediation(
            text = "If the network is yours, switch the router to WPA2 or WPA3, or replace a router that " +
                "offers neither, then forget the network on the phone and join it again. Forget WEP " +
                "networks you don't run: Settings › Network & internet › Internet (or Wi-Fi) › Saved " +
                "networks. If you must use one, use a VPN on it.",
            settingsActions = listOf(SettingsActions.WIFI_SAVED_NETWORKS, SettingsActions.WIFI),
        ),
        minSdk = 30,
        requires = setOf(Grant.DUMP),
        timeout = 20.seconds,
        failsWhen = "a saved Wi-Fi network uses WEP",
    )

    override suspend fun run(context: ScanContext): Outcome = dumpsys.checkSavedNetworks(context.sdkInt, WifiConcern.WEP) { saved, source ->
        val wep = saved.filter { it.usesWep == true }
        val unread = saved.count { it.usesWep == null }

        val evidence = buildList {
            add(Evidence("Saved Wi-Fi networks", saved.size.toString(), source))
            add(Evidence("Using WEP", wep.size.toString(), source))
            if (unread > 0) add(Evidence("WEP status unverified", unread.toString(), source))
            // A network's name can say where you live, work or travel.
            wep.forEach {
                add(Evidence("WEP network", it.ssid, source, note = it.autojoinNote, personal = true))
            }
        }
        if (wep.isNotEmpty()) {
            val n = wep.size
            return@checkSavedNetworks Outcome.fail(
                "${count(n, "saved Wi-Fi network uses", "saved Wi-Fi networks use")} WEP: ${wep.map { it.ssid }.joinNames()}",
                evidence,
            )
        }
        when {
            saved.isEmpty() -> Outcome.pass("No saved Wi-Fi networks", evidence)
            unread > 0 -> Outcome.unknown("Could not rule out WEP for ${count(unread, "saved Wi-Fi network")}", evidence)
            else -> Outcome.pass("No saved Wi-Fi network uses WEP", evidence)
        }
    }
}
