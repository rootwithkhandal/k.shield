package com.khandal.kshield.app.checks.shizuku

import com.khandal.kshield.app.checks.base.PackageInventory
import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Evidence
import com.khandal.kshield.app.core.Grant
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.evaluate
import com.khandal.kshield.app.core.toEvidence
import kotlin.time.Duration.Companion.seconds

class CompanionAssociationsCheck(
    private val associations: () -> Reading<Set<String>>,
    private val packages: PackageInventory,
) : Check {
    override val spec = CheckSpec(
        id = "APPS-4203",
        category = Category.APPS,
        title = "Apps with companion-device associations",
        severity = Severity.INFO,
        explanation = "Apps can be associated with watches, wearables and other devices through Android's " +
            "companion-device service. An association can support background access. This check lists " +
            "associated apps in this profile. Device names and addresses are omitted.",
        remediation = Remediation(
            "Review the listed apps and remove unused associations in the companion app or Connected devices settings.",
        ),
        minSdk = 35,
        requires = setOf(Grant.SHIZUKU),
        timeout = 20.seconds,
        failsWhen = "never (lists apps with companion-device associations in this profile)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val read = associations()
        val count = read.toEvidence("Apps with companion associations") { it.size.toString() }
        return read.evaluate("Companion associations", listOf(count)) { apps ->
            if (apps.isEmpty()) return@evaluate Outcome.pass("No companion-device associations in this profile", listOf(count))
            val evidence = apps.sorted().map { pkg ->
                Evidence("Associated app", "${packages.label(pkg)} ($pkg)", read.source, packageName = pkg)
            }
            Outcome.pass("Apps with companion-device associations: ${apps.size}", listOf(count) + evidence)
        }
    }
}
