package com.khandal.kshield.app.checks.base

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.Severity

object StalkerwareCheck : Check {
    private const val INACTIVE = "Currently not running by design."

    override val spec = CheckSpec(
        id = "SUSP-5007",
        category = Category.SUSPICIOUS_APPS,
        title = "Known stalkerware and monitoring apps (inactive)",
        severity = Severity.INFO,
        explanation = "$INACTIVE k.shield no longer compares installed apps against a list of known stalkerware.",
        remediation = Remediation("No action is needed for this inactive check."),
        failsWhen = "never (inactive by design)",
    )

    override suspend fun run(context: ScanContext): Outcome = Outcome.unsupported(INACTIVE)
}
