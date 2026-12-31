package com.khandal.kshield.app.feature.reports

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Insights
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.khandal.kshield.app.R
import com.khandal.kshield.app.UiState
import com.khandal.kshield.app.core.AttackSurfaceGraph
import com.khandal.kshield.app.report.BaselineProfile
import com.khandal.kshield.app.report.NetworkExposure
import com.khandal.kshield.app.report.RemediationMode
import com.khandal.kshield.app.report.RemediationPlanner
import com.khandal.kshield.app.report.RiskScorer
import com.khandal.kshield.app.report.SecurityBaseline
import com.khandal.kshield.app.ui.SectionCard

private val BUILT_IN_PROFILES = listOf(
    BaselineProfile.STANDARD,
    BaselineProfile.STRICT,
    BaselineProfile.HIGH_SECURITY,
    BaselineProfile.ENTERPRISE,
)

@Composable
internal fun SecurityInsightsCard(state: UiState) {
    val result = state.result ?: return
    var selectedProfile by rememberSaveable { mutableStateOf(BaselineProfile.STANDARD) }
    val na = stringResource(R.string.insights_na)

    val risk = remember(result, state.muted) {
        RiskScorer.assess(result.findings, state.muted)
    }
    val graph = remember(result, state.muted, state.trusted) {
        AttackSurfaceGraph.from(result.findings, state.muted, state.trusted)
    }
    val baselineReport = remember(result, state.muted, state.device, selectedProfile) {
        SecurityBaseline.evaluate(
            baseline = SecurityBaseline.builtIn(selectedProfile),
            findings = result.findings,
            sdkInt = result.context.sdkInt,
            manufacturer = state.device?.manufacturer.orEmpty(),
            muted = state.muted,
        )
    }
    val network = remember(result, state.muted) {
        NetworkExposure.assess(result.findings, state.muted)
    }
    val steps = remember(result, state.muted) {
        RemediationPlanner.plan(result.findings, state.muted)
    }

    SectionCard(
        title = stringResource(R.string.insights_title),
        icon = Icons.Rounded.Insights,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                text = stringResource(
                    R.string.insights_posture,
                    risk.postureScore?.toString() ?: na,
                    risk.confidenceScore,
                ),
                style = MaterialTheme.typography.titleSmall,
            )
            if (risk.correlations.isNotEmpty()) {
                Text(
                    text = stringResource(R.string.insights_correlations, risk.correlations.size),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.error,
                )
                for (correlation in risk.correlations.take(3)) {
                    Text(
                        text = "• ${correlation.title}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            HorizontalDivider()

            Text(
                text = stringResource(R.string.insights_attack_paths, graph.paths.size),
                style = MaterialTheme.typography.labelLarge,
            )
            if (graph.paths.isEmpty()) {
                Text(
                    text = stringResource(R.string.insights_attack_paths_none),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                for (path in graph.paths.take(3)) {
                    Text(
                        text = "• ${path.title}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            HorizontalDivider()

            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                for (profile in BUILT_IN_PROFILES) {
                    val label = SecurityBaseline.builtIn(profile).name
                    FilterChip(
                        selected = selectedProfile == profile,
                        onClick = { selectedProfile = profile },
                        label = { Text(label) },
                    )
                }
            }
            val compliance = baselineReport.compliancePercent?.let { "$it%" } ?: na
            Text(
                text = stringResource(R.string.insights_baseline, baselineReport.baseline.name, compliance),
                style = MaterialTheme.typography.labelLarge,
            )
            Text(
                text = stringResource(
                    R.string.insights_baseline_counts,
                    baselineReport.compliantCount,
                    baselineReport.deviationCount,
                    baselineReport.unknownCount,
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            HorizontalDivider()

            Text(
                text = stringResource(R.string.insights_network, network.exposureScore?.toString() ?: na),
                style = MaterialTheme.typography.labelLarge,
            )
            for (warning in network.warnings.take(2)) {
                Text(
                    text = "• $warning",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            Spacer(Modifier.height(2.dp))
            val assisted = steps.count { it.mode == RemediationMode.ASSISTED }
            val guided = steps.count { it.mode == RemediationMode.GUIDED }
            Text(
                text = stringResource(R.string.insights_remediation, assisted, guided),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
