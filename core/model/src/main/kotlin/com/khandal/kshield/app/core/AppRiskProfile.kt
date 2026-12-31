package com.khandal.kshield.app.core

import java.util.Locale

enum class AppCategoryHint {
    CALCULATOR,
    TORCH,
    WALLPAPER,
    CAMERA,
    NOTES,
    BROWSER,
    MESSAGING,
    UNKNOWN,
}

enum class ReputationStatus {
    UNKNOWN,
    CLEAN_REFERENCE,
    FLAGGED,
}

data class AppCapabilityProfile(
    val packageName: String,
    val label: String,
    val installer: String? = null,
    val signerSha256: String? = null,
    val targetSdk: Int? = null,
    val minSdk: Int? = null,
    val requestedPermissions: Set<String> = emptySet(),
    val grantedPermissions: Set<String> = emptySet(),
    val accessibilityEnabled: Boolean = false,
    val deviceAdmin: Boolean = false,
    val notificationAccess: Boolean = false,
    val overlayAllowed: Boolean = false,
    val backgroundUnrestricted: Boolean = false,
    val exportedComponentCount: Int = 0,
    val trackerIndicators: Set<String> = emptySet(),
    val reputation: ReputationStatus = ReputationStatus.UNKNOWN,
    val categoryHint: AppCategoryHint = AppCategoryHint.UNKNOWN,
)

data class CapabilityWarning(
    val code: String,
    val severity: Severity,
    val message: String,
)

/**
 * Contextual capability-risk assessment for a single installed app.
 *
 * Explicitly avoids claiming malware detection: highlights mismatches between an app's apparent
 * purpose, granted capabilities, exported surface, and optional offline reference indicators.
 */
data class AppRiskAssessment(
    val profile: AppCapabilityProfile,
    /** 0–100 (higher = more capability risk to review). */
    val riskScore: Int,
    val warnings: List<CapabilityWarning>,
    val disclaimer: String = AppRiskProfiler.DISCLAIMER,
)

object AppRiskProfiler {
    const val DISCLAIMER = "Capability and permission anomaly profile only; does not perform malware detection."

    private val SMS_PERMS = setOf(
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
    )
    private val CALL_LOG_PERMS = setOf("android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG")
    private const val MIC_PERM = "android.permission.RECORD_AUDIO"
    private const val BG_LOCATION_PERM = "android.permission.ACCESS_BACKGROUND_LOCATION"

    private val MINIMAL_CATEGORIES = setOf(
        AppCategoryHint.CALCULATOR,
        AppCategoryHint.TORCH,
        AppCategoryHint.WALLPAPER,
        AppCategoryHint.NOTES,
    )

    fun inferCategory(packageName: String, label: String): AppCategoryHint {
        val text = "${packageName.lowercase(Locale.ROOT)} ${label.lowercase(Locale.ROOT)}"
        return when {
            "calculator" in text || ".calc" in text -> AppCategoryHint.CALCULATOR
            "flashlight" in text || "torch" in text -> AppCategoryHint.TORCH
            "wallpaper" in text -> AppCategoryHint.WALLPAPER
            "notes" in text || "notepad" in text -> AppCategoryHint.NOTES
            "camera" in text -> AppCategoryHint.CAMERA
            "browser" in text || "chrome" in text || "firefox" in text -> AppCategoryHint.BROWSER
            "messages" in text || "messenger" in text || "sms" in text -> AppCategoryHint.MESSAGING
            else -> AppCategoryHint.UNKNOWN
        }
    }

    fun assess(profile: AppCapabilityProfile): AppRiskAssessment {
        val category = if (profile.categoryHint == AppCategoryHint.UNKNOWN) {
            inferCategory(profile.packageName, profile.label)
        } else {
            profile.categoryHint
        }
        val warnings = mutableListOf<CapabilityWarning>()
        var score = 0

        val allPerms = profile.requestedPermissions + profile.grantedPermissions
        val hasSms = allPerms.any { it in SMS_PERMS }
        val hasCallLog = allPerms.any { it in CALL_LOG_PERMS }
        val hasMic = MIC_PERM in profile.grantedPermissions || MIC_PERM in profile.requestedPermissions
        val hasBgLocation = BG_LOCATION_PERM in profile.grantedPermissions

        if (profile.reputation == ReputationStatus.FLAGGED) {
            warnings += CapabilityWarning("reputation-flagged", Severity.CRITICAL, "Matches a flagged offline reference entry.")
            score += 60
        }

        if (category in MINIMAL_CATEGORIES) {
            if (hasSms || hasCallLog) {
                warnings += CapabilityWarning(
                    "category-sms-mismatch",
                    Severity.WARNING,
                    "${category.name.lowercase(Locale.ROOT)} app requests SMS or call-log permissions.",
                )
                score += 30
            }
            if (profile.accessibilityEnabled) {
                warnings += CapabilityWarning(
                    "category-accessibility-mismatch",
                    Severity.WARNING,
                    "${category.name.lowercase(Locale.ROOT)} app has accessibility access enabled.",
                )
                score += 30
            }
            if (hasMic) {
                warnings += CapabilityWarning(
                    "category-mic-mismatch",
                    Severity.NOTICE,
                    "${category.name.lowercase(Locale.ROOT)} app requests microphone access.",
                )
                score += 15
            }
            if (hasBgLocation) {
                warnings += CapabilityWarning(
                    "category-location-mismatch",
                    Severity.NOTICE,
                    "${category.name.lowercase(Locale.ROOT)} app holds background location access.",
                )
                score += 15
            }
        }

        if (profile.accessibilityEnabled && profile.notificationAccess && profile.backgroundUnrestricted) {
            warnings += CapabilityWarning(
                "combo-a11y-notif-bg",
                Severity.WARNING,
                "Combines accessibility, notification access, and unrestricted background execution.",
            )
            score += 25
        } else if (profile.accessibilityEnabled && profile.overlayAllowed) {
            warnings += CapabilityWarning(
                "combo-a11y-overlay",
                Severity.WARNING,
                "Combines accessibility access with overlay drawing capability.",
            )
            score += 20
        }

        if (profile.deviceAdmin) {
            warnings += CapabilityWarning("device-admin", Severity.NOTICE, "Active device administrator privileges.")
            score += 15
        }

        if (profile.targetSdk != null && profile.targetSdk <= 27) {
            warnings += CapabilityWarning(
                "old-target-sdk",
                Severity.NOTICE,
                "Targets API ${profile.targetSdk} (Android 8.1 or older), bypassing newer platform restrictions.",
            )
            score += 15
        }

        if (profile.exportedComponentCount >= 5) {
            warnings += CapabilityWarning(
                "large-exported-surface",
                Severity.NOTICE,
                "Exposes ${profile.exportedComponentCount} exported components to other apps.",
            )
            score += 10
        }

        if (profile.trackerIndicators.isNotEmpty()) {
            warnings += CapabilityWarning(
                "tracker-indicators",
                Severity.INFO,
                "Detected ${profile.trackerIndicators.size} embedded tracker or SDK indicator(s).",
            )
            score += minOf(profile.trackerIndicators.size * 3, 12)
        }

        val sorted = warnings.sortedWith(compareByDescending<CapabilityWarning> { it.severity }.thenBy { it.code })
        return AppRiskAssessment(
            profile = profile.copy(categoryHint = category),
            riskScore = score.coerceIn(0, 100),
            warnings = sorted,
        )
    }
}
