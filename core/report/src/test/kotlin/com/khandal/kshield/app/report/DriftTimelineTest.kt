package com.khandal.kshield.app.report

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Finding
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.Status
import kotlin.test.Test
import kotlin.test.assertEquals

class DriftTimelineTest {

    private fun finding(id: String, status: Status, severity: Severity = Severity.WARNING) = Finding(
        spec = CheckSpec(id, Category.DEVICE_INTEGRITY, id, severity, "Why.", Remediation("Fix.")),
        status = status,
        severity = severity,
        summary = "$id=$status",
        evidence = emptyList(),
        elapsedMillis = 1,
    )

    @Test
    fun `classifies debugging integrity policy and coverage transitions honestly`() {
        val before = listOf(
            finding("ACCS-2011", Status.PASS),
            finding("INTG-1040", Status.PASS, Severity.CRITICAL),
            finding("NETW-3001", Status.PASS),
            finding("INTG-1050", Status.FAIL, Severity.CRITICAL),
            finding("APPS-4003", Status.FAIL),
        )
        val after = listOf(
            finding("ACCS-2011", Status.FAIL),
            finding("INTG-1040", Status.FAIL, Severity.CRITICAL),
            finding("NETW-3001", Status.FAIL),
            finding("INTG-1050", Status.UNKNOWN, Severity.CRITICAL),
            finding("APPS-4003", Status.PASS),
        )
        val drift = DriftDetector.compare(before, after, "2026-12-31T17:00:00Z", policyCheckIds = setOf("NETW-3001"))
        val byId = drift.events.associateBy { it.checkId }
        assertEquals(DriftEventType.DEBUGGING_CHANGED, byId.getValue("ACCS-2011").type)
        assertEquals(DriftEventType.INTEGRITY_CHANGED, byId.getValue("INTG-1040").type)
        assertEquals(DriftEventType.POLICY_VIOLATION, byId.getValue("NETW-3001").type)
        assertEquals(DriftEventType.COVERAGE_LOST, byId.getValue("INTG-1050").type)
        assertEquals(DriftEventType.RESOLVED, byId.getValue("APPS-4003").type)
        assertEquals(3, drift.regressions)
        assertEquals(1, drift.resolved)
        assertEquals(1, drift.coverageLost)
    }

    @Test
    fun `ignores muted checks`() {
        val drift = DriftDetector.compare(
            listOf(finding("ACCS-2011", Status.PASS)),
            listOf(finding("ACCS-2011", Status.FAIL)),
            "2026-12-31T17:00:00Z",
            muted = setOf("ACCS-2011"),
        )
        assertEquals(0, drift.events.size)
    }
}
