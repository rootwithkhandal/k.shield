package com.khandal.kshield.app.report

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ReportIntegrityTest {

    @Test
    fun `sha256 matches known test vector`() {
        assertEquals(
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            ReportIntegrity.sha256("hello"),
        )
    }

    @Test
    fun `wrap and verify succeed on unchanged payload and fail on tamper`() {
        val payload = "{\"schema\":\"kshield-report\"}\n"
        val envelope = ReportIntegrity.wrap(payload, generatedAtUtc = "2026-12-29T14:00:00.000Z", scanSessionId = "session-1")
        assertTrue(ReportIntegrity.verify(envelope))
        assertFalse(ReportIntegrity.verify(envelope.copy(payload = payload + " ")))
        assertFalse(ReportIntegrity.verify(envelope.copy(reportSha256 = "not-a-hash")))
    }

    @Test
    fun `rendered envelope includes integrity metadata and explicit disclaimer`() {
        val envelope = ReportIntegrity.wrap("{}", generatedAtUtc = "2026-12-29T14:00:00.000Z", scanSessionId = "abc-123")
        val json = ReportIntegrity.renderEnvelope(envelope)
        assertTrue("\"schema\": \"kshield-report-envelope\"" in json)
        assertTrue("\"scanSessionId\": \"abc-123\"" in json)
        assertTrue("\"algorithm\": \"SHA-256\"" in json)
        assertTrue("does not guarantee legal chain of custody" in json)
    }
}
