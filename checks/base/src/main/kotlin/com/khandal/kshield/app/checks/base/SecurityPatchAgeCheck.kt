package com.khandal.kshield.app.checks.base

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Evidence
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.SettingsActions
import com.khandal.kshield.app.core.Source
import com.khandal.kshield.app.core.evaluate
import com.khandal.kshield.app.core.toEvidence
import java.time.LocalDate
import java.time.format.DateTimeParseException
import java.time.temporal.ChronoUnit

class SecurityPatchAgeCheck(private val build: BuildInfo) : Check {

    override val spec = CheckSpec(
        id = "INTG-1010",
        category = Category.DEVICE_INTEGRITY,
        title = "Security patch age",
        severity = Severity.WARNING,
        explanation = "The security patch level is the date of the newest Android security bulletin " +
            "the OS says it includes. Since 2025 most fixes ship in quarterly releases, so a level " +
            "older than about 90 days has missed at least one, and publicly known vulnerabilities " +
            "stay open.",
        remediation = Remediation(
            text = "Install pending system updates from Software update in Settings. On some phones " +
                "it is under System. If the vendor no longer ships updates, the device is end-of-life: " +
                "plan to replace it or move to a maintained OS that supports relocking the bootloader.",
            settingsActions = listOf(SettingsActions.SAMSUNG_SOFTWARE_UPDATE, SettingsActions.SYSTEM_UPDATE),
        ),
        failsWhen = "the security patch is older than 90 days (critical when over a year old)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val patch = build.securityPatch()
        val today = context.startedAt.toLocalDate()
        val evidence = listOf(
            patch.toEvidence("Security patch level"),
            Evidence("Reference date", today.toString(), Source("device clock at scan start")),
        )
        return patch.evaluate("Security patch level", evidence) { raw ->
            val date = parse(raw)
                ?: return@evaluate Outcome.unknown("Unrecognized security patch level \"$raw\"", evidence)
            val age = ChronoUnit.DAYS.between(date, today)
            when {
                age < -MAX_DAYS_AHEAD ->
                    Outcome.unknown("Patch level $date is ${days(-age)} ahead of the device clock", evidence)
                age <= 0 -> Outcome.pass("Patch level $date is current", evidence)
                age <= CURRENT_DAYS -> Outcome.pass("Patch level $date is ${days(age)} old", evidence)
                age <= STALE_DAYS -> Outcome.fail("Patch level $date is ${days(age)} old", evidence)
                else -> Outcome.fail(
                    "Patch level $date is ${days(age)} old, over a year",
                    evidence,
                    escalation = Severity.CRITICAL,
                )
            }
        }
    }

    private fun parse(raw: String): LocalDate? =
        try {
            LocalDate.parse(raw.trim())
        } catch (e: DateTimeParseException) {
            null
        }

    companion object {
        /** Up to one quarterly release plus OEM rollout time counts as current. */
        const val CURRENT_DAYS = 90L

        /** Beyond a year the FAIL escalates to CRITICAL. */
        const val STALE_DAYS = 365L

        /** OEMs sometimes ship next month's level early; further ahead means the clock is wrong. */
        const val MAX_DAYS_AHEAD = 45L
    }
}
