package com.khandal.kshield.app.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class AttackSurfaceGraphTest {

    private val source = Source("test")

    private fun failFinding(
        id: String,
        title: String,
        severity: Severity = Severity.WARNING,
        evidence: List<Evidence> = emptyList(),
    ) = Finding(
        spec = CheckSpec(id, Category.DEVICE_INTEGRITY, title, severity, "Explanation.", Remediation("Fix.")),
        status = Status.FAIL,
        severity = severity,
        summary = "$title failed",
        evidence = evidence,
        elapsedMillis = 1,
    )

    @Test
    fun `builds multi-hop device attack paths from failing checks`() {
        val graph = AttackSurfaceGraph.from(
            listOf(
                failFinding("INTG-1010", "Security patch age"),
                failFinding("ACCS-2011", "USB debugging"),
                failFinding("INTG-1040", "Bootloader lock", Severity.CRITICAL),
                failFinding("NETW-3003", "User CA certificates"),
                failFinding("NETW-3001", "Private DNS"),
            ),
        )
        val pathIds = graph.paths.map { it.id }
        assertTrue("path:patch-debug-bootloader" in pathIds)
        assertTrue("path:ca-dns" in pathIds)
        assertEquals(Severity.CRITICAL, graph.paths.first().risk)
        assertTrue(graph.edges.any { it.from == "debug:usb" && it.to == "integrity:patch" })
    }

    @Test
    fun `includes suspicious app capability chains and honors single-user guard`() {
        val pkg = "com.example.stealth"
        val singleUserPass = Finding(
            spec = CheckSpec("APPS-4017", Category.APPS, "Profiles", Severity.INFO, "Why.", Remediation("Fix.")),
            status = Status.PASS,
            severity = Severity.INFO,
            summary = "One user",
            evidence = listOf(Evidence("Users and profiles of the phone", "1", source)),
            elapsedMillis = 1,
        )
        val appRow = Evidence("App", "Stealth ($pkg)", source, packageName = pkg, trust = Trust.COUNTED)
        val graph = AttackSurfaceGraph.from(
            listOf(
                singleUserPass,
                failFinding("SUSP-5001", "Hidden app", evidence = listOf(appRow)),
                failFinding("APPS-4001", "Accessibility services", evidence = listOf(appRow)),
            ),
        )
        assertTrue(graph.nodes.any { it.id == "app:$pkg" && it.kind == NodeKind.APP })
        assertTrue(graph.paths.any { it.id == "app-chain:$pkg" })
        assertEquals(2, graph.edges.count { it.from == "app:$pkg" })
    }
}
