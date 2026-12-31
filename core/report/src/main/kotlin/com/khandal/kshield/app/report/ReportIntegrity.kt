package com.khandal.kshield.app.report

import java.security.MessageDigest
import java.util.Locale
import java.util.UUID

/**
 * Integrity wrapper around a rendered JSON report body.
 *
 * Computes a canonical SHA-256 hex digest of the UTF-8 report string and attaches a per-export
 * session identifier. Does NOT claim legal chain of custody or immunity from OS compromise.
 */
data class IntegrityEnvelope(
    val scanSessionId: String,
    val reportSha256: String,
    val generatedAtUtc: String,
    val payload: String,
    val schema: String = ReportIntegrity.ENVELOPE_SCHEMA,
    val schemaVersion: Int = ReportIntegrity.ENVELOPE_VERSION,
    val disclaimer: String = ReportIntegrity.DISCLAIMER,
)

object ReportIntegrity {
    const val ENVELOPE_SCHEMA = "kshield-report-envelope"
    const val ENVELOPE_VERSION = 1
    const val DISCLAIMER =
        "SHA-256 verifies that this payload matches what was exported; it does not guarantee legal chain of custody or absence of OS compromise."

    fun sha256(content: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(content.encodeToByteArray())
        return digest.joinToString("") { "%02x".format(Locale.ROOT, it) }
    }

    fun wrap(
        payloadJson: String,
        generatedAtUtc: String,
        scanSessionId: String = UUID.randomUUID().toString(),
    ): IntegrityEnvelope = IntegrityEnvelope(
        scanSessionId = scanSessionId,
        reportSha256 = sha256(payloadJson),
        generatedAtUtc = generatedAtUtc,
        payload = payloadJson,
    )

    /** Constant-time verification of the payload against [IntegrityEnvelope.reportSha256]. */
    fun verify(envelope: IntegrityEnvelope): Boolean {
        val expected = envelope.reportSha256.lowercase(Locale.ROOT)
        if (!SHA256_HEX.matches(expected)) return false
        val actual = sha256(envelope.payload)
        return MessageDigest.isEqual(actual.encodeToByteArray(), expected.encodeToByteArray())
    }

    fun renderEnvelope(envelope: IntegrityEnvelope): String {
        val root = linkedMapOf<String, Any?>(
            "schema" to envelope.schema,
            "schemaVersion" to envelope.schemaVersion,
            "scanSessionId" to envelope.scanSessionId,
            "generatedAtUtc" to envelope.generatedAtUtc,
            "algorithm" to "SHA-256",
            "reportSha256" to envelope.reportSha256,
            "disclaimer" to envelope.disclaimer,
            "payload" to envelope.payload,
        )
        return JsonReport.encodeValue(root)
    }

    private val SHA256_HEX = Regex("[0-9a-f]{64}")
}
