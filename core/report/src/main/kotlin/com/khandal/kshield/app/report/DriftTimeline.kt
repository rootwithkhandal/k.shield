package com.khandal.kshield.app.report

import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Finding
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.Status

enum class DriftEventType {
    REGRESSION,
    RESOLVED,
    SEVERITY_ESCALATED,
    COVERAGE_LOST,
    COVERAGE_GAINED,
    DEBUGGING_CHANGED,
    INTEGRITY_CHANGED,
    PATCH_CHANGED,
    POLICY_VIOLATION,
}

data class DriftEvent(
    val type: DriftEventType,
    val checkId: String,
    val title: String,
    val previousStatus: Status?,
    val currentStatus: Status,
    val severity: Severity,
    val summary: String,
    val recordedAtUtc: String,
)

data class DriftSummary(
    val recordedAtUtc: String,
    val events: List<DriftEvent>,
) {
    val regressions: Int
        get() = events.count {
            it.type == DriftEventType.REGRESSION ||
                it.type == DriftEventType.SEVERITY_ESCALATED ||
                it.type == DriftEventType.POLICY_VIOLATION ||
                it.type == DriftEventType.DEBUGGING_CHANGED ||
                it.type == DriftEventType.INTEGRITY_CHANGED
        }

    val resolved: Int get() = events.count { it.type == DriftEventType.RESOLVED }
    val coverageLost: Int get() = events.count { it.type == DriftEventType.COVERAGE_LOST }
}

/**
 * Classifies posture drift between two completed scans without storing raw package inventories.
 *
 * Unreadable/unsupported checks never count as resolved: moving from FAIL to UNKNOWN is reported
 * as [DriftEventType.COVERAGE_LOST].
 */
object DriftDetector {
    private val DEBUGGING_CHECKS = setOf("ACCS-2010", "ACCS-2011", "ACCS-2012", "ACCS-2013")
    private val INTEGRITY_CHECKS = setOf("INTG-1040", "INTG-1041", "INTG-1050", "INTG-1060", "INTG-1201")
    private val PATCH_CHECKS = setOf("INTG-1010", "INTG-1011", "INTG-1012")

    fun compare(
        previous: List<Finding>,
        current: List<Finding>,
        recordedAtUtc: String,
        muted: Set<String> = emptySet(),
        policyCheckIds: Set<String> = emptySet(),
    ): DriftSummary {
        val prevById = previous.associateBy { CheckSpec.currentId(it.spec.id) }
        val normalizedMuted = muted.mapTo(mutableSetOf()) { CheckSpec.currentId(it) }
        val normalizedPolicy = policyCheckIds.mapTo(mutableSetOf()) { CheckSpec.currentId(it) }
        val events = mutableListOf<DriftEvent>()

        for (now in current) {
            val id = CheckSpec.currentId(now.spec.id)
            if (id in normalizedMuted) continue
            val before = prevById[id] ?: continue
            val beforeScored = before.status == Status.PASS || before.status == Status.FAIL
            val nowScored = now.status == Status.PASS || now.status == Status.FAIL

            val type = when {
                before.status == Status.PASS && now.status == Status.FAIL -> when {
                    id in normalizedPolicy -> DriftEventType.POLICY_VIOLATION
                    id in INTEGRITY_CHECKS -> DriftEventType.INTEGRITY_CHANGED
                    id in DEBUGGING_CHECKS -> DriftEventType.DEBUGGING_CHANGED
                    id in PATCH_CHECKS -> DriftEventType.PATCH_CHANGED
                    else -> DriftEventType.REGRESSION
                }
                before.status == Status.FAIL && now.status == Status.FAIL && now.severity > before.severity ->
                    DriftEventType.SEVERITY_ESCALATED
                before.status == Status.FAIL && now.status == Status.PASS -> when {
                    id in PATCH_CHECKS -> DriftEventType.PATCH_CHANGED
                    else -> DriftEventType.RESOLVED
                }
                beforeScored && !nowScored -> DriftEventType.COVERAGE_LOST
                !beforeScored && nowScored -> DriftEventType.COVERAGE_GAINED
                else -> null
            }

            if (type != null) {
                events += DriftEvent(
                    type = type,
                    checkId = id,
                    title = now.spec.title,
                    previousStatus = before.status,
                    currentStatus = now.status,
                    severity = now.severity,
                    summary = now.summary,
                    recordedAtUtc = recordedAtUtc,
                )
            }
        }

        val sorted = events.sortedWith(compareByDescending<DriftEvent> { it.severity }.thenBy { it.checkId })
        return DriftSummary(recordedAtUtc, sorted)
    }
}
