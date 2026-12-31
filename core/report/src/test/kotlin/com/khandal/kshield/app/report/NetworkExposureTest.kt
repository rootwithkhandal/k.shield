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

class NetworkExposureTest {

    private fun net(id: String, status: Status, severity: Severity = Severity.WARNING) = Finding(
        spec = CheckSpec(id, Category.NETWORK, id, severity, "Why.", Remediation("Fix.")),
        status = status,
        severity = severity,
        summary = "$id=$status",
        evidence = emptyList(),
        elapsedMillis = 1,
    )

    @Test
    fun `flags compounding passive network warnings and tracks unknowns`() {
        val summary = NetworkExposure.assess(
            listOf(
                net("NETW-3003", Status.FAIL),
                net("NETW-3001", Status.FAIL),
                net("NETW-3007", Status.FAIL),
                net("NETW-3005", Status.FAIL),
                net("NETW-3301", Status.UNKNOWN, Severity.NOTICE),
            ),
        )
        assertEquals(Severity.WARNING, summary.riskLevel)
        assertEquals(0, summary.exposureScore)
        assertEquals(2, summary.warnings.size)
        assertEquals(listOf("NETW-3301"), summary.unknownChecks)
    }

    @Test
    fun `returns null exposure score when no network checks were scored`() {
        val summary = NetworkExposure.assess(listOf(net("NETW-3001", Status.UNKNOWN)))
        assertNull(summary.exposureScore)
        assertTrue(summary.warnings.isEmpty())
    }
}
