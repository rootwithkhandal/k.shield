package com.khandal.kshield.app.checks.base

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.evaluate

class BackupStatusCheck(private val settings: SystemSettings) : Check {
    override val spec = CheckSpec(
        id = "APPS-4022",
        category = Category.APPS,
        title = "Android backup status",
        severity = Severity.INFO,
        explanation = "This shows the Android backup switch for this profile. Backups made within individual " +
            "apps or through other services are outside this check.",
        remediation = Remediation("Search Settings for Backup to review what is included and when it last ran."),
        failsWhen = "never (reports the Android backup switch)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val backup = settings.secure("backup_enabled")
        val evidence = listOf(backup.settingEvidence("Android backup"))
        return backup.evaluate("The Android backup switch", evidence) { value ->
            when (switchState(value)) {
                SwitchState.ON -> Outcome.pass("Android backup is on", evidence)
                SwitchState.OFF -> Outcome.pass("Android backup is off", evidence)
                else -> Outcome.unknown("Could not verify the Android backup switch", evidence)
            }
        }
    }
}
