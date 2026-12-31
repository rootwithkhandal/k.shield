package com.khandal.kshield.app.core

import java.time.ZoneOffset
import java.time.ZonedDateTime
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking

class DeclarativeCheckTest {

    private val source = Source("fake")
    private val context = ScanContext(ZonedDateTime.of(2026, 12, 31, 12, 0, 0, 0, ZoneOffset.UTC), sdkInt = 35)

    private fun spec(id: String) =
        CheckSpec(id, Category.ACCESS_CONTROL, id, Severity.WARNING, "Why.", Remediation("Fix."))

    @Test
    fun `missing keys return unknown rather than false pass`() = runBlocking {
        val def = DeclarativeCheckSpec(spec("ACCS-2099"), FactPredicate.Equals("adb_enabled", "0"))
        val check = DeclarativeCheck(def) { Reading.Value(emptyMap(), source) }
        assertEquals(Status.UNKNOWN, check.run(context).status)

        val pass = DeclarativeCheck(def) { Reading.Value(mapOf("adb_enabled" to "0"), source) }
        assertEquals(Status.PASS, pass.run(context).status)

        val fail = DeclarativeCheck(def) { Reading.Value(mapOf("adb_enabled" to "1"), source) }
        assertEquals(Status.FAIL, fail.run(context).status)
    }

    @Test
    fun `propagates unsupported and unavailable readings`() = runBlocking {
        val def = DeclarativeCheckSpec(spec("ACCS-2098"), FactPredicate.Present("k"))
        val unsup = DeclarativeCheck(def) { Reading.Unsupported("no api", source) }
        assertEquals(Status.UNSUPPORTED, unsup.run(context).status)

        val unavail = DeclarativeCheck(def) { Reading.Unavailable("denied", source) }
        assertEquals(Status.UNKNOWN, unavail.run(context).status)
    }

    @Test
    fun `allOf anyOf and cycle detection behave accurately`() {
        val facts = mapOf("a" to "1", "b" to "2")
        assertEquals(
            PredicateResult.PASS,
            DeclarativeCheck.evaluate(
                FactPredicate.AllOf(listOf(FactPredicate.Equals("a", "1"), FactPredicate.NotEquals("b", "3"))),
                facts,
            ),
        )
        assertEquals(
            PredicateResult.UNKNOWN,
            DeclarativeCheck.evaluate(
                FactPredicate.AnyOf(listOf(FactPredicate.Equals("a", "9"), FactPredicate.Equals("missing", "1"))),
                facts,
            ),
        )
        val a = DeclarativeCheckSpec(spec("ACCS-2090"), FactPredicate.Present("a"), dependsOn = setOf("ACCS-2091"))
        val b = DeclarativeCheckSpec(spec("ACCS-2091"), FactPredicate.Present("b"), dependsOn = setOf("ACCS-2090"))
        assertTrue(DeclarativeCheck.hasCycle(listOf(a, b)))
        assertFalse(DeclarativeCheck.hasCycle(listOf(a, b.copy(dependsOn = emptySet()))))
    }
}
