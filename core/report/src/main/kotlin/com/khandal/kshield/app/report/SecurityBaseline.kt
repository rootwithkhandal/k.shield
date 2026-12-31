package com.khandal.kshield.app.report

import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Finding
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.Status
import java.util.Locale

enum class BaselineProfile { STANDARD, STRICT, HIGH_SECURITY, ENTERPRISE, CUSTOM }

data class BaselineRule(
    val checkId: String,
    val required: Boolean = true,
    val expectedStatus: Status = Status.PASS,
    val severityOverride: Severity? = null,
    val minSdk: Int = CheckSpec.MIN_SDK,
    val maxSdk: Int = Int.MAX_VALUE,
    /** Empty means applies to all OEMs; otherwise case-insensitive allowlist. */
    val manufacturers: Set<String> = emptySet(),
    val rationale: String = "",
)

data class BaselineDefinition(
    val id: String,
    val name: String,
    val version: Int,
    val profile: BaselineProfile,
    val rules: List<BaselineRule>,
)

enum class RuleStatus { COMPLIANT, DEVIATION, UNKNOWN, NOT_APPLICABLE }

data class BaselineResult(
    val checkId: String,
    val rule: BaselineRule,
    val observedStatus: Status?,
    val effectiveSeverity: Severity?,
    val status: RuleStatus,
    val message: String,
)

data class BaselineReport(
    val baseline: BaselineDefinition,
    val results: List<BaselineResult>,
    val compliantCount: Int,
    val deviationCount: Int,
    val unknownCount: Int,
    val notApplicableCount: Int,
) {
    /** Compliance percentage among evaluated (compliant + deviation) rules; null if none evaluated. */
    val compliancePercent: Int?
        get() {
            val total = compliantCount + deviationCount
            return if (total == 0) null else (compliantCount * 100) / total
        }
}

object SecurityBaseline {

    private val STANDARD_RULES = listOf(
        BaselineRule("INTG-1010", rationale = "Keep Android security patches current."),
        BaselineRule("INTG-1020", rationale = "Device storage must be encrypted."),
        BaselineRule("INTG-1040", rationale = "Bootloader should be locked."),
        BaselineRule("ACCS-2001", rationale = "A secure screen lock must be set."),
        BaselineRule("ACCS-2011", rationale = "Disable USB debugging when not actively developing."),
        BaselineRule("APPS-4015", rationale = "Keep install-time app verification enabled."),
        BaselineRule("NETW-3003", rationale = "Avoid untrusted user-installed CA certificates."),
    )

    private val STRICT_RULES = STANDARD_RULES + listOf(
        BaselineRule("INTG-1041", rationale = "Keep OEM unlocking disabled."),
        BaselineRule("INTG-1050", rationale = "Avoid persistent root access on daily devices."),
        BaselineRule("ACCS-2007", minSdk = 29, rationale = "Use a strong PIN or password rather than a weak pattern."),
        BaselineRule("ACCS-2010", rationale = "Disable Developer options when unused."),
        BaselineRule("ACCS-2012", minSdk = 30, rationale = "Keep wireless debugging disabled."),
        BaselineRule("NETW-3001", minSdk = 28, rationale = "Enable Private DNS or a trusted VPN."),
        BaselineRule("NETW-3005", minSdk = 31, rationale = "Avoid open or WEP Wi-Fi networks."),
    )

    private val HIGH_SECURITY_RULES = STRICT_RULES + listOf(
        BaselineRule("INTG-1201", severityOverride = Severity.CRITICAL, rationale = "SELinux must remain enforcing."),
        BaselineRule("INTG-1060", severityOverride = Severity.CRITICAL, rationale = "Run signed production OS builds."),
        BaselineRule("ACCS-2201", minSdk = 30, rationale = "Enable SIM PIN protection."),
        BaselineRule("NETW-3201", rationale = "Enforce always-on VPN lockdown without exemptions."),
        BaselineRule("NETW-3202", minSdk = 34, rationale = "Require cellular encryption where supported."),
        BaselineRule("NETW-3010", rationale = "Disable 2G cellular fallback."),
    )

    private val ENTERPRISE_RULES = STANDARD_RULES + listOf(
        BaselineRule("INTG-1050", severityOverride = Severity.CRITICAL, rationale = "Managed endpoints must not be rooted."),
        BaselineRule("INTG-1060", rationale = "Use signed production builds."),
        BaselineRule("INTG-1070", rationale = "Keep WebView updated."),
        BaselineRule("ACCS-2007", minSdk = 29, rationale = "Enforce strong screen lock credentials."),
        BaselineRule("ACCS-2012", minSdk = 30, rationale = "Wireless debugging must remain disabled."),
        BaselineRule("APPS-4003", rationale = "No debuggable apps installed."),
        BaselineRule("NETW-3007", rationale = "Do not route corporate traffic through unexpected HTTP proxies."),
        BaselineRule("NETW-3108", minSdk = 30, rationale = "Enterprise Wi-Fi must validate server certificates."),
    )

    fun builtIn(profile: BaselineProfile): BaselineDefinition = when (profile) {
        BaselineProfile.STANDARD -> BaselineDefinition("builtin-standard", "Standard", 1, profile, STANDARD_RULES)
        BaselineProfile.STRICT -> BaselineDefinition("builtin-strict", "Strict", 1, profile, STRICT_RULES)
        BaselineProfile.HIGH_SECURITY -> BaselineDefinition("builtin-high-security", "High Security", 1, profile, HIGH_SECURITY_RULES)
        BaselineProfile.ENTERPRISE -> BaselineDefinition("builtin-enterprise", "Enterprise", 1, profile, ENTERPRISE_RULES)
        BaselineProfile.CUSTOM -> BaselineDefinition("custom", "Custom", 1, profile, emptyList())
    }

    fun evaluate(
        baseline: BaselineDefinition,
        findings: List<Finding>,
        sdkInt: Int,
        manufacturer: String = "",
        muted: Set<String> = emptySet(),
    ): BaselineReport {
        val byId = findings.associateBy { CheckSpec.currentId(it.spec.id) }
        val normalizedMuted = muted.mapTo(mutableSetOf()) { CheckSpec.currentId(it) }
        val oem = manufacturer.lowercase(Locale.ROOT)

        val results = baseline.rules.map { rule ->
            val id = CheckSpec.currentId(rule.checkId)
            val oemMatches = rule.manufacturers.isEmpty() ||
                rule.manufacturers.any { it.lowercase(Locale.ROOT) == oem }
            if (sdkInt !in rule.minSdk..rule.maxSdk || !oemMatches) {
                return@map BaselineResult(id, rule, null, null, RuleStatus.NOT_APPLICABLE, "Not applicable on this SDK or OEM.")
            }
            if (id in normalizedMuted) {
                return@map BaselineResult(id, rule, null, null, RuleStatus.UNKNOWN, "Check is muted.")
            }
            val finding = byId[id]
                ?: return@map BaselineResult(id, rule, null, null, RuleStatus.UNKNOWN, "Check did not run in this scan.")
            val effectiveSeverity = rule.severityOverride ?: finding.severity
            when (finding.status) {
                rule.expectedStatus -> BaselineResult(id, rule, finding.status, effectiveSeverity, RuleStatus.COMPLIANT, finding.summary)
                Status.PASS, Status.FAIL -> BaselineResult(id, rule, finding.status, effectiveSeverity, RuleStatus.DEVIATION, finding.summary)
                Status.UNKNOWN, Status.UNSUPPORTED, Status.MANUAL_REVIEW ->
                    BaselineResult(id, rule, finding.status, effectiveSeverity, RuleStatus.UNKNOWN, finding.summary)
            }
        }

        return BaselineReport(
            baseline = baseline,
            results = results,
            compliantCount = results.count { it.status == RuleStatus.COMPLIANT },
            deviationCount = results.count { it.status == RuleStatus.DEVIATION },
            unknownCount = results.count { it.status == RuleStatus.UNKNOWN },
            notApplicableCount = results.count { it.status == RuleStatus.NOT_APPLICABLE },
        )
    }
}
