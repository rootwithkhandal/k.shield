package com.khandal.kshield.app.report

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Finding
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.Status
import kotlin.test.Test
import kotlin.test.assertEquals

class RemediationPlanTest {

    private fun failFinding(id: String, severity: Severity, remediation: Remediation) = Finding(
        spec = CheckSpec(id, Category.ACCESS_CONTROL, id, severity, "Why.", remediation),
        status = Status.FAIL,
        severity = severity,
        summary = "$id failed",
        evidence = emptyList(),
        elapsedMillis = 1,
    )

    @Test
    fun `ranks by severity and distinguishes assisted vs guided steps`() {
        val steps = RemediationPlanner.plan(
            listOf(
                failFinding("ACCS-2011", Severity.WARNING, Remediation("Turn off.", settingsActions = listOf("android.settings.APPLICATION_DEVELOPMENT_SETTINGS"))),
                failFinding("INTG-1040", Severity.CRITICAL, Remediation("Lock bootloader.", command = "fastboot flashing lock")),
                failFinding("ACCS-2010", Severity.NOTICE, Remediation("Turn off.")).copy(status = Status.PASS),
            ),
        )
        assertEquals(listOf("INTG-1040", "ACCS-2011"), steps.map { it.checkId })
        assertEquals(RemediationMode.GUIDED, steps[0].mode)
        assertEquals(RemediationMode.ASSISTED, steps[1].mode)
    }
}
