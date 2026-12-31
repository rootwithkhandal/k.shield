package com.khandal.kshield.app.report

import java.security.PublicKey
import java.security.Signature
import java.util.Base64

/**
 * Signed offline threat-intelligence bundle for user-initiated import (e.g., via SAF).
 *
 * Uses `SHA256withECDSA` (P-256), supported natively on Android API 26+ and all modern JVMs
 * with zero external dependencies and zero `INTERNET` permission.
 */
data class IntelBundle(
    val schemaVersion: Int,
    val datasetType: String,
    val sequenceNumber: Long,
    val issuedAtEpochSeconds: Long,
    val expiresAtEpochSeconds: Long,
    val payloadJson: String,
    val signatureBase64: String,
    val signerKeyId: String,
)

sealed interface IntelVerification {
    data class Valid(val bundle: IntelBundle, val expired: Boolean) : IntelVerification
    data class Rejected(val reason: String) : IntelVerification
}

object IntelBundleVerifier {
    const val SUPPORTED_SCHEMA_VERSION = 1
    const val SIGNATURE_ALGORITHM = "SHA256withECDSA"

    /** Deterministic signing message binding every header field and the SHA-256 of the payload. */
    fun canonicalMessage(bundle: IntelBundle): ByteArray = buildString {
        append("kshield-intel\n")
        append(bundle.schemaVersion).append('\n')
        append(bundle.datasetType).append('\n')
        append(bundle.sequenceNumber).append('\n')
        append(bundle.issuedAtEpochSeconds).append('\n')
        append(bundle.expiresAtEpochSeconds).append('\n')
        append(ReportIntegrity.sha256(bundle.payloadJson))
    }.encodeToByteArray()

    fun verify(
        bundle: IntelBundle,
        trustedPublicKeys: Map<String, PublicKey>,
        currentSequenceNumber: Long,
        nowEpochSeconds: Long,
    ): IntelVerification {
        if (bundle.schemaVersion != SUPPORTED_SCHEMA_VERSION) {
            return IntelVerification.Rejected("unsupported schema version ${bundle.schemaVersion}")
        }
        if (!DATASET_TYPE.matches(bundle.datasetType)) {
            return IntelVerification.Rejected("invalid dataset type '${bundle.datasetType.take(32)}'")
        }
        if (bundle.sequenceNumber <= 0) {
            return IntelVerification.Rejected("sequence number must be positive")
        }
        if (bundle.expiresAtEpochSeconds < bundle.issuedAtEpochSeconds) {
            return IntelVerification.Rejected("expiry precedes issue time")
        }
        if (bundle.sequenceNumber <= currentSequenceNumber) {
            return IntelVerification.Rejected(
                "rollback rejected: sequence ${bundle.sequenceNumber} <= installed $currentSequenceNumber",
            )
        }
        val key = trustedPublicKeys[bundle.signerKeyId]
            ?: return IntelVerification.Rejected("unknown signer key '${bundle.signerKeyId}'")
        if (bundle.signatureBase64.length > MAX_SIGNATURE_BASE64_LENGTH) {
            return IntelVerification.Rejected("signature exceeds maximum length")
        }
        val sigBytes = try {
            Base64.getDecoder().decode(bundle.signatureBase64)
        } catch (_: IllegalArgumentException) {
            return IntelVerification.Rejected("invalid base64 signature")
        }
        val verified = try {
            Signature.getInstance(SIGNATURE_ALGORITHM).run {
                initVerify(key)
                update(canonicalMessage(bundle))
                verify(sigBytes)
            }
        } catch (_: Exception) {
            return IntelVerification.Rejected("signature verification error")
        }
        if (!verified) {
            return IntelVerification.Rejected("signature does not match pinned key")
        }
        return IntelVerification.Valid(
            bundle = bundle,
            expired = nowEpochSeconds > bundle.expiresAtEpochSeconds,
        )
    }

    private const val MAX_SIGNATURE_BASE64_LENGTH = 256
    private val DATASET_TYPE = Regex("[a-z0-9][a-z0-9._-]{0,63}")
}
