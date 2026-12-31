package com.khandal.kshield.app.core

enum class NodeKind {
    APP,
    CAPABILITY,
    DEBUG_INTERFACE,
    NETWORK_INTERFACE,
    TRUST_STORE,
    INTEGRITY,
}

data class GraphNode(
    val id: String,
    val kind: NodeKind,
    val label: String,
    val checkId: String? = null,
    val packageName: String? = null,
)

data class GraphEdge(
    val from: String,
    val to: String,
    val relation: String,
    val checkId: String,
    val severity: Severity,
)

data class AttackPath(
    val id: String,
    val title: String,
    val risk: Severity,
    val nodeIds: List<String>,
    val rationale: String,
)

/**
 * Local device attack-surface relationship graph built strictly from completed scan findings.
 *
 * Reuses [appsToReview] so app attribution honors the same `APPS-4017` single-user check and
 * `Trust` filtering semantics. Does not perform extra probes or cross-profile guessing.
 */
data class AttackSurfaceGraph(
    val nodes: List<GraphNode>,
    val edges: List<GraphEdge>,
    val paths: List<AttackPath>,
    val unattributedFindings: Boolean,
) {
    companion object {
        private val DEVICE_NODES = listOf(
            "INTG-1010" to GraphNode("integrity:patch", NodeKind.INTEGRITY, "Outdated security patch", "INTG-1010"),
            "INTG-1040" to GraphNode("integrity:bootloader", NodeKind.INTEGRITY, "Unlocked bootloader", "INTG-1040"),
            "INTG-1050" to GraphNode("integrity:root", NodeKind.INTEGRITY, "Root access", "INTG-1050"),
            "INTG-1201" to GraphNode("integrity:selinux", NodeKind.INTEGRITY, "SELinux permissive or disabled", "INTG-1201"),
            "ACCS-2011" to GraphNode("debug:usb", NodeKind.DEBUG_INTERFACE, "USB debugging", "ACCS-2011"),
            "ACCS-2012" to GraphNode("debug:wireless", NodeKind.DEBUG_INTERFACE, "Wireless debugging", "ACCS-2012"),
            "NETW-3001" to GraphNode("net:dns", NodeKind.NETWORK_INTERFACE, "No Private DNS", "NETW-3001"),
            "NETW-3003" to GraphNode("trust:user-ca", NodeKind.TRUST_STORE, "User CA certificate", "NETW-3003"),
            "NETW-3012" to GraphNode("trust:system-ca", NodeKind.TRUST_STORE, "Added system CA certificate", "NETW-3012"),
            "NETW-3301" to GraphNode("net:listeners", NodeKind.NETWORK_INTERFACE, "Network-listening app", "NETW-3301"),
        )

        fun from(
            findings: List<Finding>,
            muted: Set<String> = emptySet(),
            trusted: Set<String> = emptySet(),
        ): AttackSurfaceGraph {
            val activeFails = findings.asSequence()
                .filter { it.spec.id !in muted && it.status == Status.FAIL }
                .associateBy { it.spec.id }

            val nodes = linkedMapOf<String, GraphNode>()
            val edges = mutableListOf<GraphEdge>()
            val paths = mutableListOf<AttackPath>()

            for ((checkId, node) in DEVICE_NODES) {
                if (checkId in activeFails) {
                    nodes[node.id] = node
                }
            }

            val reviews = appsToReview(findings, muted, trusted)
            for (app in reviews.apps) {
                val appNodeId = "app:${app.packageName}"
                nodes[appNodeId] = GraphNode(
                    id = appNodeId,
                    kind = NodeKind.APP,
                    label = app.label,
                    packageName = app.packageName,
                )
                for (finding in app.findings) {
                    val capId = "cap:${finding.spec.id}"
                    nodes.getOrPut(capId) {
                        GraphNode(capId, NodeKind.CAPABILITY, finding.spec.title, checkId = finding.spec.id)
                    }
                    edges += GraphEdge(
                        from = appNodeId,
                        to = capId,
                        relation = "holds",
                        checkId = finding.spec.id,
                        severity = activeFails[finding.spec.id]?.severity ?: finding.spec.severity,
                    )
                }
                if (AppAssessment.SUSPICIOUS in app.assessments) {
                    val capNodes = app.findings.map { "cap:${it.spec.id}" }
                    paths += AttackPath(
                        id = "app-chain:${app.packageName}",
                        title = "${app.label}: combined high-risk capabilities",
                        risk = Severity.WARNING,
                        nodeIds = listOf(appNodeId) + capNodes,
                        rationale = "Reasons: ${app.reasons.joinToString(", ") { it.name.lowercase().replace('_', ' ') }}.",
                    )
                }
            }

            fun linkIfPresent(from: String, to: String, relation: String, checkId: String, severity: Severity) {
                if (from in nodes && to in nodes) {
                    edges += GraphEdge(from, to, relation, checkId, severity)
                }
            }

            linkIfPresent("debug:usb", "integrity:patch", "exposes", "ACCS-2011", Severity.WARNING)
            linkIfPresent("debug:wireless", "integrity:patch", "exposes", "ACCS-2012", Severity.WARNING)
            linkIfPresent("integrity:root", "integrity:bootloader", "weakens", "INTG-1050", Severity.CRITICAL)
            linkIfPresent("trust:user-ca", "net:dns", "compounds", "NETW-3003", Severity.WARNING)
            linkIfPresent("trust:system-ca", "net:dns", "compounds", "NETW-3012", Severity.WARNING)

            if ("integrity:patch" in nodes && "debug:usb" in nodes && "integrity:bootloader" in nodes) {
                paths += AttackPath(
                    id = "path:patch-debug-bootloader",
                    title = "Unpatched OS + USB debugging + unlocked bootloader",
                    risk = Severity.CRITICAL,
                    nodeIds = listOf("debug:usb", "integrity:patch", "integrity:bootloader"),
                    rationale = "An attacker with physical or ADB access can exploit known bugs and bypass verified boot.",
                )
            }
            if ("integrity:root" in nodes && "integrity:selinux" in nodes) {
                paths += AttackPath(
                    id = "path:root-selinux",
                    title = "Root access with weakened SELinux",
                    risk = Severity.CRITICAL,
                    nodeIds = listOf("integrity:root", "integrity:selinux"),
                    rationale = "Mandatory access controls are weakened while elevated privileges are available.",
                )
            }
            if ("trust:user-ca" in nodes && "net:dns" in nodes) {
                paths += AttackPath(
                    id = "path:ca-dns",
                    title = "Traffic interception exposure",
                    risk = Severity.WARNING,
                    nodeIds = listOf("trust:user-ca", "net:dns"),
                    rationale = "A user-installed CA combined with missing Private DNS raises MITM exposure.",
                )
            }

            val sortedPaths = paths.sortedWith(compareByDescending<AttackPath> { it.risk }.thenBy { it.id })
            return AttackSurfaceGraph(nodes.values.toList(), edges, sortedPaths, reviews.unattributedFindings)
        }
    }
}
