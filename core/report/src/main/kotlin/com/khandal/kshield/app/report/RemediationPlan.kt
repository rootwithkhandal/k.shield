package com.khandal.kshield.app.report

import com.khandal.kshield.app.core.Finding
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.Status

/**
 * Strictly read-only remediation modes matching k.shield's non-negotiable invariant:
 * never modifies device settings, files, or state on behalf of the user.
 */
enum class RemediationMode {
    /** Manual instructions and optional copyable command. */
    GUIDED,

    /** Opens the relevant Android Settings or App info screen for the user. */
    ASSISTED,
}

data class RemediationStep(
    val checkId: String,
    val title: String,
    val severity: Severity,
    val mode: RemediationMode,
    val summary: String,
    val instructions: String,
    val settingsActions: List<String>,
    val appSettingsActions: List<String>,
    val command: String?,
    val highlightKey: String?,
)

object RemediationPlanner {
    fun plan(findings: List<Finding>, muted: Set<String> = emptySet()): List<RemediationStep> =
        findings.withoutMuted(muted)
            .filter { it.status == Status.FAIL }
            .sortedWith(compareByDescending<Finding> { it.severity }.thenBy { it.spec.id })
            .map { finding ->
                val rem = finding.spec.remediation
                val mode = if (rem.settingsActions.isNotEmpty() || rem.appSettingsActions.isNotEmpty()) {
                    RemediationMode.ASSISTED
                } else {
                    RemediationMode.GUIDED
                }
                RemediationStep(
                    checkId = finding.spec.id,
                    title = finding.spec.title,
                    severity = finding.severity,
                    mode = mode,
                    summary = finding.summary,
                    instructions = rem.text,
                    settingsActions = rem.settingsActions,
                    appSettingsActions = rem.appSettingsActions,
                    command = rem.command,
                    highlightKey = rem.highlightKey,
                )
            }
}
