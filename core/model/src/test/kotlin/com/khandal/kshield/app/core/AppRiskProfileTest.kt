package com.khandal.kshield.app.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class AppRiskProfileTest {

    @Test
    fun `calculator requesting sms accessibility and mic triggers mismatch warnings`() {
        val profile = AppCapabilityProfile(
            packageName = "com.example.calculator",
            label = "Simple Calculator",
            requestedPermissions = setOf("android.permission.READ_SMS", "android.permission.RECORD_AUDIO"),
            accessibilityEnabled = true,
            targetSdk = 27,
        )
        val assessment = AppRiskProfiler.assess(profile)
        val codes = assessment.warnings.map { it.code }.toSet()
        assertEquals(AppCategoryHint.CALCULATOR, assessment.profile.categoryHint)
        assertTrue("category-sms-mismatch" in codes)
        assertTrue("category-accessibility-mismatch" in codes)
        assertTrue("category-mic-mismatch" in codes)
        assertTrue("old-target-sdk" in codes)
        assertTrue(assessment.riskScore >= 80)
        assertTrue("does not perform malware detection" in assessment.disclaimer)
    }

    @Test
    fun `ordinary app with no risky signals stays at zero score`() {
        val assessment = AppRiskProfiler.assess(
            AppCapabilityProfile(packageName = "com.example.reader", label = "Reader", targetSdk = 35),
        )
        assertEquals(0, assessment.riskScore)
        assertTrue(assessment.warnings.isEmpty())
    }

    @Test
    fun `flagged offline reputation and combo signals escalate risk`() {
        val assessment = AppRiskProfiler.assess(
            AppCapabilityProfile(
                packageName = "com.example.agent",
                label = "Helper",
                accessibilityEnabled = true,
                notificationAccess = true,
                backgroundUnrestricted = true,
                reputation = ReputationStatus.FLAGGED,
                exportedComponentCount = 6,
                trackerIndicators = setOf("tracker.a", "tracker.b"),
            ),
        )
        val codes = assessment.warnings.map { it.code }.toSet()
        assertTrue("reputation-flagged" in codes)
        assertTrue("combo-a11y-notif-bg" in codes)
        assertTrue("large-exported-surface" in codes)
        assertTrue("tracker-indicators" in codes)
        assertEquals(100, assessment.riskScore)
    }
}
