package com.khandal.kshield.app.checks.base

import com.khandal.kshield.app.core.Category
import com.khandal.kshield.app.core.Check
import com.khandal.kshield.app.core.CheckSpec
import com.khandal.kshield.app.core.Evidence
import com.khandal.kshield.app.core.Outcome
import com.khandal.kshield.app.core.Reading
import com.khandal.kshield.app.core.Remediation
import com.khandal.kshield.app.core.ScanContext
import com.khandal.kshield.app.core.SettingsActions
import com.khandal.kshield.app.core.Severity
import com.khandal.kshield.app.core.evaluate
import com.khandal.kshield.app.core.toEvidence

class UserCertificatesCheck(private val certificates: CertificateStore) : Check {

    override val spec = CheckSpec(
        id = "NETW-3003",
        category = Category.NETWORK,
        title = "User CA certificates",
        severity = Severity.WARNING,
        explanation = "An installed certificate authority can be used to decrypt the TLS traffic of apps " +
            "that trust user certificates, for example on a school or company network that inspects " +
            "traffic. One you did not knowingly install is a red flag.",
        remediation = Remediation(
            text = "Under Settings › Security › Encryption & credentials › Trusted credentials › User, " +
                "remove certificates you do not need (the location varies by vendor).",
            settingsActions = listOf(SettingsActions.TRUSTED_CREDENTIALS_USER, SettingsActions.SECURITY),
        ),
        failsWhen = "a user-installed CA certificate can intercept TLS",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val certs = certificates.userCertificates()
        val evidence = when (certs) {
            is Reading.Value ->
                if (certs.value.isEmpty()) {
                    listOf(Evidence("User certificates", "none", certs.source))
                } else {
                    certs.value.map { Evidence("Certificate", "${it.subject} (expires ${it.expires ?: "?"})", certs.source) }
                }
            else -> listOf(certs.toEvidence("User certificates"))
        }
        return certs.evaluate("Certificate store", evidence) { list ->
            if (list.isEmpty()) {
                Outcome.pass("No user-installed CA certificates", evidence)
            } else {
                Outcome.fail(
                    "${count(list.size, "user CA certificate")} installed: ${list.map { it.subject }.joinNames()}",
                    evidence,
                )
            }
        }
    }
}
