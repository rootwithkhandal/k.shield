package com.khandal.kshield.app.report

import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class IntelBundleTest {

    private fun signedBundle(
        seq: Long = 2,
        expiresAt: Long = 2_000,
        payload: String = """{"items":[]}""",
        keyId: String = "root-1",
    ): Pair<IntelBundle, Map<String, java.security.PublicKey>> {
        val pair = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val unsigned = IntelBundle(
            schemaVersion = 1,
            datasetType = "trackers",
            sequenceNumber = seq,
            issuedAtEpochSeconds = 1_000,
            expiresAtEpochSeconds = expiresAt,
            payloadJson = payload,
            signatureBase64 = "",
            signerKeyId = keyId,
        )
        val sig = Signature.getInstance(IntelBundleVerifier.SIGNATURE_ALGORITHM).run {
            initSign(pair.private)
            update(IntelBundleVerifier.canonicalMessage(unsigned))
            sign()
        }
        return unsigned.copy(signatureBase64 = Base64.getEncoder().encodeToString(sig)) to mapOf(keyId to pair.public)
    }

    @Test
    fun `accepts valid signature and flags expiry`() {
        val (bundle, keys) = signedBundle(seq = 2, expiresAt = 2_000)
        val fresh = IntelBundleVerifier.verify(bundle, keys, currentSequenceNumber = 1, nowEpochSeconds = 1_500)
        assertTrue(fresh is IntelVerification.Valid)
        assertFalse(fresh.expired)

        val expired = IntelBundleVerifier.verify(bundle, keys, currentSequenceNumber = 1, nowEpochSeconds = 2_500)
        assertTrue(expired is IntelVerification.Valid)
        assertTrue(expired.expired)
    }

    @Test
    fun `rejects tampered payload rollback and unknown signer`() {
        val (bundle, keys) = signedBundle(seq = 2)
        assertTrue(
            IntelBundleVerifier.verify(bundle.copy(payloadJson = """{"items":["x"]}"""), keys, 1, 1_500)
                is IntelVerification.Rejected,
        )
        assertTrue(
            IntelBundleVerifier.verify(bundle, keys, currentSequenceNumber = 2, nowEpochSeconds = 1_500)
                is IntelVerification.Rejected,
        )
        assertTrue(
            IntelBundleVerifier.verify(bundle, emptyMap(), currentSequenceNumber = 1, nowEpochSeconds = 1_500)
                is IntelVerification.Rejected,
        )
        assertTrue(
            IntelBundleVerifier.verify(bundle.copy(datasetType = "trackers\n99"), keys, 1, 1_500)
                is IntelVerification.Rejected,
        )
        assertTrue(
            IntelBundleVerifier.verify(bundle.copy(sequenceNumber = 0), keys, -1, 1_500)
                is IntelVerification.Rejected,
        )
        assertTrue(
            IntelBundleVerifier.verify(bundle.copy(signatureBase64 = "A".repeat(300)), keys, 1, 1_500)
                is IntelVerification.Rejected,
        )
    }
}
