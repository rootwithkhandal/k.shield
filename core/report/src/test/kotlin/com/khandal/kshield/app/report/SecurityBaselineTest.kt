package com.khandal.kshield.app.report

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Finding
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.Status
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SecurityBaselineTest {

    private fun finding(id: String, status: Status, severity: Severity = Severity.WARNING) = Finding(
        spec = CheckSpec(id, Category.DEVICE_INTEGRITY, id, severity, "Explanation.", Remediation("Fix.")),
        status = status,
        severity = severity,
        summary = "$id is $status",
        evidence = emptyList(),
        elapsedMillis = 1,
    )

    @Test
    fun `evaluates compliant deviations and unknowns honestly`() {
        val baseline = SecurityBaseline.builtIn(BaselineProfile.STANDARD)
        val report = SecurityBaseline.evaluate(
            baseline = baseline,
            findings = listOf(
                finding("INTG-1010", Status.PASS),
                finding("INTG-1020", Status.FAIL, Severity.CRITICAL),
                finding("ACCS-2001", Status.UNKNOWN, Severity.CRITICAL),
            ),
            sdkInt = 35,
        )
        assertEquals(1, report.compliantCount)
        assertEquals(1, report.deviationCount)
        assertEquals(baseline.rules.size - 2, report.unknownCount)
        assertEquals(50, report.compliancePercent)
    }

    @Test
    fun `respects sdk range oem filter and muted checks`() {
        val custom = BaselineDefinition(
            id = "custom-1",
            name = "Custom",
            version = 1,
            profile = BaselineProfile.CUSTOM,
            rules = listOf(
                BaselineRule("NETW-3202", minSdk = 34),
                BaselineRule("ACCS-2016", manufacturers = setOf("samsung")),
                BaselineRule("ACCS-2011"),
            ),
        )
        val report = SecurityBaseline.evaluate(
            baseline = custom,
            findings = listOf(finding("ACCS-2011", Status.PASS)),
            sdkInt = 33,
            manufacturer = "Google",
            muted = setOf("ACCS-2011"),
        )
        assertEquals(2, report.notApplicableCount)
        assertEquals(1, report.unknownCount)
        assertNull(report.compliancePercent)
        assertTrue(report.results.first { it.checkId == "NETW-3202" }.status == RuleStatus.NOT_APPLICABLE)
        assertTrue(report.results.first { it.checkId == "ACCS-2016" }.status == RuleStatus.NOT_APPLICABLE)
        assertTrue(report.results.first { it.checkId == "ACCS-2011" }.status == RuleStatus.UNKNOWN)
    }
}
