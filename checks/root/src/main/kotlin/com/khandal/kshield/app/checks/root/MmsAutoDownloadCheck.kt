package com.khandal.kshield.app.checks.root

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Evidence
import com.khandal.kshield.app.core.Grant
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.toEvidence
import kotlin.time.Duration.Companion.seconds

class MmsAutoDownloadCheck(private val root: RootShellProbe) : Check {

    override val spec = CheckSpec(
        id = "APPS-4305",
        category = Category.APPS,
        title = "MMS auto-download",
        severity = Severity.INFO,
        explanation = "When MMS auto-download is on, your messaging app can fetch incoming picture and video " +
            "messages before you tap them. Turning it off lets you decide which MMS messages to download. " +
            "This check reads the default SMS app's setting on supported builds of AOSP Messaging, per SIM.",
        remediation = Remediation(
            text = "In your default SMS app, open Settings and look for Auto-retrieve or Auto-download MMS. " +
                "In Google Messages, open Messages settings › Advanced › Auto-download MMS. " +
                "Check each SIM if your app has separate SIM settings.",
        ),
        requires = setOf(Grant.ROOT),
        timeout = 15.seconds,
        failsWhen = "MMS auto-download is on for an active SIM (information only)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val reading = root.mmsAutoDownload()
        val label = "MMS auto-download"
        return when (reading) {
            is Reading.Unavailable -> Outcome.unknown("Couldn’t verify MMS auto-download", listOf(reading.toEvidence(label)))
            is Reading.Unsupported -> Outcome.unsupported(reading.reason, listOf(reading.toEvidence(label)))
            is Reading.Value -> {
                val settings = reading.value
                val evidence = settings.flatMap { setting ->
                    val sim = "SIM subscription ${setting.subscriptionId}"
                    listOf(
                        Evidence("$sim · auto-download", switchLabel(setting.enabled), reading.source),
                        Evidence(
                            "$sim · while roaming", switchLabel(setting.whileRoaming), reading.source,
                            note = "Only used when MMS auto-download is on",
                        ),
                    )
                }
                when {
                    settings.isEmpty() -> Outcome.unsupported("No active SIM subscriptions", evidence)
                    settings.any { it.enabled == true } -> Outcome.fail("MMS auto-download is on for at least one SIM", evidence)
                    settings.any { it.enabled == null } -> Outcome.unknown("Couldn’t verify MMS auto-download for every SIM", evidence)
                    else -> Outcome.pass("MMS auto-download is off for all active SIMs", evidence)
                }
            }
        }
    }

    private fun switchLabel(value: Boolean?): String = when (value) {
        true -> "On"
        false -> "Off"
        null -> "Couldn’t verify"
    }
}
