package com.khandal.kshield.app.report

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Finding
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.Status
import kotlin.math.roundToInt

/** Explains how one failing check contributed to the contextual risk score. */
data class RiskFactor(
    val checkId: String,
    val title: String,
    val severity: Severity,
    val baseWeight: Int,
    /** 0.5..1.5 multiplier based on category exploitability profile. */
    val exploitability: Double,
    /** 0.5..1.5 multiplier based on exposure surface. */
    val exposure: Double,
    /** 0.5..1.2 multiplier reflecting prerequisites (lower when harder to exploit). */
    val prerequisites: Double,
    val contribution: Int,
    val rationale: String,
)

/** Declarative cross-finding rule: boosts risk when multiple weaknesses compound each other. */
data class CorrelationRule(
    val id: String,
    val title: String,
    /** All listed check IDs must be unmuted FAILs for the rule to fire. */
    val requiredFailures: Set<String>,
    val bonusRisk: Int,
    val rationale: String,
)

data class TriggeredCorrelation(
    val ruleId: String,
    val title: String,
    val checkIds: List<String>,
    val bonusRisk: Int,
    val rationale: String,
)

/**
 * Contextual security posture assessment built alongside [HardeningIndex].
 *
 * Keeps [HardeningIndex] unchanged for backward compatibility while separating observed posture
 * from scan [confidenceScore] and accounting for compounding combinations of weaknesses.
 */
data class RiskAssessment(
    /** 0–100 (100 = lowest observed risk), or null when no weighted check was evaluated. */
    val postureScore: Int?,
    /** 0–100 indicator of how much of the scan could actually be verified. */
    val confidenceScore: Int,
    val rawRisk: Int,
    val maxRisk: Int,
    val baseIndex: HardeningIndex,
    /** Highest-contribution factors first. */
    val factors: List<RiskFactor>,
    val correlations: List<TriggeredCorrelation>,
)

object RiskScorer {

    /**
     * Built-in compounding rules using verified catalog IDs (`docs/CHECKS.md`).
     */
    val DEFAULT_RULES: List<CorrelationRule> = listOf(
        CorrelationRule(
            id = "outdated-patch-debugging-bootloader",
            title = "Outdated patch with debugging and unlocked bootloader",
            requiredFailures = setOf("INTG-1010", "ACCS-2011", "INTG-1040"),
            bonusRisk = 18,
            rationale = "Known OS vulnerabilities combine with active USB debugging and an unlocked bootloader to make persistent compromise far easier.",
        ),
        CorrelationRule(
            id = "outdated-patch-debugging",
            title = "Outdated security patch with active debugging",
            requiredFailures = setOf("INTG-1010", "ACCS-2011"),
            bonusRisk = 10,
            rationale = "An active debugging interface expands reachable attack surface on an unpatched OS.",
        ),
        CorrelationRule(
            id = "root-and-unlocked-bootloader",
            title = "Root access with unlocked bootloader",
            requiredFailures = setOf("INTG-1050", "INTG-1040"),
            bonusRisk = 14,
            rationale = "Verified boot guarantees are weakened while elevated root privileges are present.",
        ),
        CorrelationRule(
            id = "intercept-ca-without-private-dns",
            title = "User CA installed without Private DNS",
            requiredFailures = setOf("NETW-3003", "NETW-3001"),
            bonusRisk = 10,
            rationale = "A user-trusted CA certificate plus unencrypted/fallback DNS makes traffic interception and spoofing easier.",
        ),
        CorrelationRule(
            id = "remote-debug-without-lock",
            title = "Wireless debugging with weak or missing screen lock",
            requiredFailures = setOf("ACCS-2012", "ACCS-2001"),
            bonusRisk = 12,
            rationale = "Network debugging combined with no secure lock screen removes both local and remote barriers.",
        ),
    )

    fun assess(
        findings: List<Finding>,
        muted: Set<String> = emptySet(),
        rules: List<CorrelationRule> = DEFAULT_RULES,
    ): RiskAssessment {
        val baseIndex = HardeningIndex.of(findings, muted)
        val active = findings.withoutMuted(muted)
        val evaluated = active.filter { it.status == Status.PASS || it.status == Status.FAIL }
        val maxWeighted = evaluated.sumOf { contextWeight(it.spec.category, it.spec.severity).contribution }

        val factors = evaluated.filter { it.status == Status.FAIL && it.severity != Severity.INFO }
            .map { finding ->
                val weight = contextWeight(finding.spec.category, finding.severity)
                RiskFactor(
                    checkId = finding.spec.id,
                    title = finding.spec.title,
                    severity = finding.severity,
                    baseWeight = weight.baseWeight,
                    exploitability = weight.exploitability,
                    exposure = weight.exposure,
                    prerequisites = weight.prerequisites,
                    contribution = weight.contribution,
                    rationale = finding.summary,
                )
            }
            .sortedWith(compareByDescending<RiskFactor> { it.contribution }.thenBy { it.checkId })

        val failedIds = evaluated.asSequence()
            .filter { it.status == Status.FAIL }
            .map { it.spec.id }
            .toSet()

        val correlations = rules.mapNotNull { rule ->
            if (rule.requiredFailures.isNotEmpty() && failedIds.containsAll(rule.requiredFailures)) {
                TriggeredCorrelation(
                    ruleId = rule.id,
                    title = rule.title,
                    checkIds = rule.requiredFailures.sorted(),
                    bonusRisk = rule.bonusRisk,
                    rationale = rule.rationale,
                )
            } else {
                null
            }
        }

        val bonusRisk = correlations.sumOf { it.bonusRisk }
        val rawRisk = (factors.sumOf { it.contribution } + bonusRisk).coerceAtLeast(0)
        val postureScore = if (maxWeighted <= 0) {
            null
        } else {
            val ratio = rawRisk.toDouble() / maxWeighted.toDouble()
            val uncapped = ((1.0 - ratio.coerceIn(0.0, 1.0)) * 100.0).roundToInt()
            if (baseIndex.cappedBy.isNotEmpty()) minOf(uncapped, HardeningIndex.CRITICAL_CAP) else uncapped
        }

        val confidenceScore = computeConfidence(active, evaluated)
        return RiskAssessment(
            postureScore = postureScore,
            confidenceScore = confidenceScore,
            rawRisk = rawRisk,
            maxRisk = maxWeighted,
            baseIndex = baseIndex,
            factors = factors,
            correlations = correlations,
        )
    }

    private fun computeConfidence(active: List<Finding>, evaluated: List<Finding>): Int {
        if (active.isEmpty()) return 0
        val coverage = evaluated.size.toDouble() / active.size.toDouble()
        val bootloader = active.firstOrNull { it.spec.id == "INTG-1040" }
        val attestationPenalty = if (bootloader != null &&
            bootloader.evidence.any { it.note?.contains("chain not checked", ignoreCase = true) == true }
        ) {
            10
        } else {
            0
        }
        return ((coverage * 100.0).roundToInt() - attestationPenalty).coerceIn(0, 100)
    }

    private data class ContextWeight(
        val baseWeight: Int,
        val exploitability: Double,
        val exposure: Double,
        val prerequisites: Double,
        val contribution: Int,
    )

    private fun contextWeight(category: Category, severity: Severity): ContextWeight {
        val base = HardeningIndex.weight(severity)
        val (exploitability, exposure, prerequisites) = when (category) {
            Category.DEVICE_INTEGRITY -> Triple(1.2, 1.2, 1.0)
            Category.ACCESS_CONTROL -> Triple(1.1, 1.1, 0.9)
            Category.NETWORK -> Triple(1.1, 1.2, 0.9)
            Category.SUSPICIOUS_APPS -> Triple(1.3, 1.1, 1.0)
            Category.APPS -> Triple(1.0, 1.0, 0.9)
            Category.PRIVACY -> Triple(0.9, 1.0, 0.9)
        }
        val contribution = (base * exploitability * exposure * prerequisites).roundToInt()
        return ContextWeight(base, exploitability, exposure, prerequisites, contribution)
    }
}
