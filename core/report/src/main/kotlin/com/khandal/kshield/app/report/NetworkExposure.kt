package com.khandal.kshield.app.report

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Finding
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.Status
import kotlin.math.roundToInt

enum class ExposureDomain {
    DNS,
    VPN,
    TLS_TRUST,
    WIFI,
    PROXY,
    CELLULAR,
    RADIOS,
    LOCAL_SERVICES,
    SHARING,
}

data class NetworkSignal(
    val domain: ExposureDomain,
    val checkId: String,
    val title: String,
    val status: Status,
    val severity: Severity,
    val summary: String,
)

/**
 * Passive, offline network exposure assessment synthesized strictly from `NETW-*` check findings.
 *
 * Performs no active probing and requires zero network permissions.
 */
data class NetworkExposureSummary(
    /** 0–100 (100 = lowest observed passive exposure), or null when no NETW checks were scored. */
    val exposureScore: Int?,
    val riskLevel: Severity,
    val signals: List<NetworkSignal>,
    val warnings: List<String>,
    val unknownChecks: List<String>,
)

object NetworkExposure {

    private val DOMAIN_BY_CHECK = mapOf(
        "NETW-3001" to ExposureDomain.DNS,
        "NETW-3002" to ExposureDomain.VPN,
        "NETW-3201" to ExposureDomain.VPN,
        "NETW-3003" to ExposureDomain.TLS_TRUST,
        "NETW-3012" to ExposureDomain.TLS_TRUST,
        "NETW-3004" to ExposureDomain.RADIOS,
        "NETW-3006" to ExposureDomain.RADIOS,
        "NETW-3008" to ExposureDomain.RADIOS,
        "NETW-3009" to ExposureDomain.RADIOS,
        "NETW-3011" to ExposureDomain.RADIOS,
        "NETW-3109" to ExposureDomain.RADIOS,
        "NETW-3005" to ExposureDomain.WIFI,
        "NETW-3101" to ExposureDomain.WIFI,
        "NETW-3102" to ExposureDomain.WIFI,
        "NETW-3103" to ExposureDomain.WIFI,
        "NETW-3104" to ExposureDomain.WIFI,
        "NETW-3105" to ExposureDomain.WIFI,
        "NETW-3107" to ExposureDomain.WIFI,
        "NETW-3108" to ExposureDomain.WIFI,
        "NETW-3007" to ExposureDomain.PROXY,
        "NETW-3010" to ExposureDomain.CELLULAR,
        "NETW-3106" to ExposureDomain.CELLULAR,
        "NETW-3202" to ExposureDomain.CELLULAR,
        "NETW-3203" to ExposureDomain.CELLULAR,
        "NETW-3013" to ExposureDomain.SHARING,
        "NETW-3302" to ExposureDomain.SHARING,
        "NETW-3301" to ExposureDomain.LOCAL_SERVICES,
    )

    fun assess(findings: List<Finding>, muted: Set<String> = emptySet()): NetworkExposureSummary {
        val network = findings.withoutMuted(muted).filter { it.spec.category == Category.NETWORK }
        val signals = network.map { finding ->
            NetworkSignal(
                domain = DOMAIN_BY_CHECK[finding.spec.id] ?: ExposureDomain.RADIOS,
                checkId = finding.spec.id,
                title = finding.spec.title,
                status = finding.status,
                severity = finding.severity,
                summary = finding.summary,
            )
        }

        val scored = network.filter { it.status == Status.PASS || it.status == Status.FAIL }
        val failed = scored.filter { it.status == Status.FAIL }
        val failedIds = failed.mapTo(mutableSetOf()) { it.spec.id }

        val warnings = mutableListOf<String>()
        if (("NETW-3003" in failedIds || "NETW-3012" in failedIds) && "NETW-3001" in failedIds) {
            warnings += "Additional CA certificates are trusted while Private DNS is inactive."
        }
        if ("NETW-3007" in failedIds && "NETW-3005" in failedIds) {
            warnings += "HTTP proxy is configured on an open or weakly secured Wi-Fi network."
        }
        if ("NETW-3301" in failedIds && "NETW-3201" in failedIds) {
            warnings += "Apps are listening on network sockets without always-on VPN lockdown."
        }
        if ("NETW-3010" in failedIds && "NETW-3202" in failedIds) {
            warnings += "2G fallback is allowed while cellular encryption is not required."
        }

        val totalWeight = scored.sumOf { HardeningIndex.weight(it.spec.severity) }
        val penaltyWeight = failed.sumOf { HardeningIndex.weight(it.severity) }
        val exposureScore = if (totalWeight == 0) {
            null
        } else {
            (((totalWeight - penaltyWeight).coerceAtLeast(0)).toDouble() * 100.0 / totalWeight.toDouble()).roundToInt()
        }

        val riskLevel = failed.maxOfOrNull { it.severity } ?: Severity.INFO
        val unknownChecks = network
            .filter { it.status != Status.PASS && it.status != Status.FAIL }
            .map { it.spec.id }

        return NetworkExposureSummary(
            exposureScore = exposureScore,
            riskLevel = riskLevel,
            signals = signals.sortedWith(compareBy<NetworkSignal> { it.domain }.thenBy { it.checkId }),
            warnings = warnings,
            unknownChecks = unknownChecks,
        )
    }
}
