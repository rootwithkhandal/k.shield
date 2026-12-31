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
 * Saved hidden networks, read from the same `dumpsys wifi` section as [OpenWifiCheck] by
 * [SavedNetworksDump]: the `HIDDEN:` field on each network's header line.
 */
class HiddenWifiCheck(private val dumpsys: Dumpsys) : Check {

    override val spec = CheckSpec(
        id = "NETW-3104",
        category = Category.NETWORK,
        title = "Hidden Wi-Fi networks",
        severity = Severity.NOTICE,
        explanation = "A hidden network doesn't announce its name, so a phone that saved one calls out that " +
            "name when it looks for Wi-Fi, wherever it is. Anyone nearby can log the name to recognize and " +
            "follow the phone or learn where you live or work, and can set up an access point with the same " +
            "name to lure the phone in. Hiding a network adds no security: its name still shows in the " +
            "traffic of every device that uses it. Android keeps the saved networks in its Wi-Fi service, " +
            "which only the ADB, Shizuku or root tier can read.",
        remediation = Remediation(
            text = "On the router, make the network visible again (turn off \"Hide SSID\" or \"Hidden network\"). " +
                "Then forget the network on the phone and join it again, so Android stops calling out its name: " +
                "Settings › Network & internet › Internet (or Wi-Fi) › Saved networks. Forget hidden networks " +
                "you no longer use.",
            settingsActions = listOf(SettingsActions.WIFI_SAVED_NETWORKS, SettingsActions.WIFI),
        ),
        minSdk = 30,
        requires = setOf(Grant.DUMP),
        timeout = 20.seconds,
        failsWhen = "a saved Wi-Fi network is hidden, so the phone calls out its name when it looks for Wi-Fi",
    )

    override suspend fun run(context: ScanContext): Outcome = dumpsys.checkSavedNetworks(context.sdkInt, WifiConcern.HIDDEN) { saved, source ->
        val hidden = saved.filter { it.hidden == true }
        val unread = saved.count { it.hidden == null }

        val evidence = buildList {
            add(Evidence("Saved Wi-Fi networks", saved.size.toString(), source))
            add(
                Evidence(
                    "Hidden",
                    hidden.size.toString(),
                    source,
                    note = if (unread > 0) "${count(unread, "network doesn't", "networks don't")} say" else null,
                ),
            )
            // A network's name can say where you live, work or travel.
            hidden.forEach {
                add(Evidence("Hidden network", it.ssid, source, note = it.autojoinNote, personal = true))
            }
        }
        if (hidden.isNotEmpty()) {
            val n = hidden.size
            return@checkSavedNetworks Outcome.fail(
                "${count(n, "saved Wi-Fi network is", "saved Wi-Fi networks are")} hidden: ${hidden.map { it.ssid }.joinNames()}",
                evidence,
            )
        }
        when {
            saved.isEmpty() -> Outcome.pass("No saved Wi-Fi networks", evidence)
            unread > 0 -> Outcome.unknown(
                "The Wi-Fi service doesn't say whether ${count(unread, "saved network is", "saved networks are")} hidden",
                evidence,
            )
            else -> Outcome.pass("No saved Wi-Fi network is hidden", evidence)
        }
    }
}
