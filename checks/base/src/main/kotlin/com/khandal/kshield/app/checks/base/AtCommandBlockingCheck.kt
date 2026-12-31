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
import com.khandal.kshield.app.core.toEvidence

class AtCommandBlockingCheck(
    private val build: BuildInfo,
    private val properties: SystemProperties,
) : Check {
    override val spec = CheckSpec(
        id = "ACCS-2016",
        category = Category.ACCESS_CONTROL,
        title = "3GPP AT command blocking (Samsung)",
        severity = Severity.NOTICE,
        explanation = "AT commands let software communicate with the cellular modem. " +
            "This check reads Samsung's AT-command blocking flag. The flag describes the phone's " +
            "configuration. Actual access depends on the firmware and the interface in use.",
        remediation = Remediation(
            text = "If your phone shows 3GPP AT commands in Developer options, keep that switch off " +
                "unless you need it for modem diagnostics.",
            settingsActions = listOf(SettingsActions.DEVELOPER_OPTIONS),
        ),
        failsWhen = "Samsung's AT-command blocking flag is explicitly off",
    )

    override suspend fun run(context: ScanContext): Outcome {
        if (!build.device().manufacturer.equals("Samsung", ignoreCase = true)) {
            return Outcome.unsupported("This check reads a Samsung-specific flag")
        }

        val reading = properties.all()
        val evidence = listOf(reading.toEvidence(BLOCK_AT_COMMANDS) { it[BLOCK_AT_COMMANDS] ?: "(not readable)" })
        return reading.evaluate("AT-command blocking flag", evidence) { values ->
            // This flag measures blocking, so 0 means blocking is off.
            when (values[BLOCK_AT_COMMANDS]) {
                "0" -> Outcome.fail("AT-command blocking flag is off", evidence)
                "1" -> Outcome.pass("AT-command blocking flag is on", evidence)
                else -> Outcome.unknown("No recognized AT-command blocking flag value", evidence)
            }
        }
    }

    private companion object {
        const val BLOCK_AT_COMMANDS = "persist.radio.block_atcmd.status"
    }
}
