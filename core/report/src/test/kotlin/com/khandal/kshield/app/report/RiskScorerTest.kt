package com.khandal.kshield.app.report

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Evidence
import com.khandal.kshield.app.core.Finding
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.Source
import com.khandal.kshield.app.core.Status
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RiskScorerTest {

    private fun finding(
        id: String,
        category: Category,
        severity: Severity,
        status: Status,
        summary: String = "summary",
        evidence: List<Evidence> = emptyList(),
    ) = Finding(
        spec = CheckSpec(id, category, id, severity, "Explanation.", Remediation("Fix.")),
        status = status,
        severity = severity,
        summary = summary,
        evidence = evidence,
        elapsedMillis = 1,
    )

    @Test
    fun `empty or skipped scan yields null score and low confidence`() {
        val skipped = listOf(finding("INTG-1010", Category.DEVICE_INTEGRITY, Severity.WARNING, Status.UNKNOWN))
        val assessment = RiskScorer.assess(skipped)
        assertNull(assessment.postureScore)
        assertEquals(0, assessment.confidenceScore)
        assertTrue(assessment.factors.isEmpty())
        assertTrue(assessment.correlations.isEmpty())
    }

    @Test
    fun `compounding failures trigger correlation bonus and critical cap`() {
        val findings = listOf(
            finding("INTG-1010", Category.DEVICE_INTEGRITY, Severity.WARNING, Status.FAIL, "Old patch"),
            finding("ACCS-2011", Category.ACCESS_CONTROL, Severity.WARNING, Status.FAIL, "USB debugging on"),
            finding("INTG-1040", Category.DEVICE_INTEGRITY, Severity.CRITICAL, Status.FAIL, "Bootloader unlocked"),
            finding("ACCS-2001", Category.ACCESS_CONTROL, Severity.CRITICAL, Status.PASS, "Lock screen set"),
        )
        val assessment = RiskScorer.assess(findings)
        val ids = assessment.correlations.map { it.ruleId }.toSet()
        assertTrue("outdated-patch-debugging-bootloader" in ids)
        assertTrue("outdated-patch-debugging" in ids)
        assertTrue(assessment.postureScore!! <= HardeningIndex.CRITICAL_CAP)
        assertEquals(100, assessment.confidenceScore)
        assertEquals(3, assessment.factors.size)
    }

    @Test
    fun `unverified attestation chain note lowers confidence score`() {
        val unverified = Evidence(
            label = "Device locked (attested)",
            value = "true",
            source = Source("Android Keystore"),
            note = "chain not checked against Google's roots, so a compromised OS could forge it",
        )
        val assessment = RiskScorer.assess(
            listOf(finding("INTG-1040", Category.DEVICE_INTEGRITY, Severity.CRITICAL, Status.PASS, evidence = listOf(unverified))),
        )
        assertEquals(90, assessment.confidenceScore)
        assertEquals(100, assessment.postureScore)
    }

    @Test
    fun `muted checks do not trigger correlations or factors`() {
        val findings = listOf(
            finding("NETW-3003", Category.NETWORK, Severity.WARNING, Status.FAIL),
            finding("NETW-3001", Category.NETWORK, Severity.WARNING, Status.FAIL),
        )
        val assessment = RiskScorer.assess(findings, muted = setOf("NETW-3003"))
        assertTrue(assessment.correlations.isEmpty())
        assertEquals(listOf("NETW-3001"), assessment.factors.map { it.checkId })
    }
}
