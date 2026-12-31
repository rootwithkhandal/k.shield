package com.khandal.kshield.app.core

/**
 * Side-effect-free predicate over key/value probe facts for declarative security checks.
 *
 * Avoids arbitrary code execution while keeping missing/unreadable facts strictly `UNKNOWN`
 * (never a false `PASS`).
 */
sealed interface FactPredicate {
    data class Equals(val key: String, val expected: String) : FactPredicate
    data class NotEquals(val key: String, val forbidden: String) : FactPredicate
    data class Present(val key: String) : FactPredicate
    data class Absent(val key: String) : FactPredicate
    data class AllOf(val predicates: List<FactPredicate>) : FactPredicate
    data class AnyOf(val predicates: List<FactPredicate>) : FactPredicate
}

enum class PredicateResult { PASS, FAIL, UNKNOWN }

data class DeclarativeCheckSpec(
    val spec: CheckSpec,
    val passWhen: FactPredicate,
    val version: Int = 1,
    val dependsOn: Set<String> = emptySet(),
) {
    init {
        require(version >= 1) { "Check ${spec.id}: version must be >= 1" }
    }
}

class DeclarativeCheck(
    val definition: DeclarativeCheckSpec,
    private val factsProvider: () -> Reading<Map<String, String>>,
) : Check {

    override val spec: CheckSpec get() = definition.spec

    override suspend fun run(context: ScanContext): Outcome = when (val reading = factsProvider()) {
        is Reading.Unsupported -> Outcome.unsupported(reading.reason, listOf(reading.toEvidence(spec.title)))
        is Reading.Unavailable -> Outcome.unknown(reading.reason, listOf(reading.toEvidence(spec.title)))
        is Reading.Value -> {
            val evidence = reading.value.entries.sortedBy { it.key }.map { (k, v) ->
                Evidence(k, v, reading.source)
            }
            when (evaluate(definition.passWhen, reading.value)) {
                PredicateResult.PASS -> Outcome.pass("${spec.title} satisfies policy", evidence)
                PredicateResult.FAIL -> Outcome.fail("${spec.title} violates policy", evidence)
                PredicateResult.UNKNOWN -> Outcome.unknown("${spec.title} lacks required facts", evidence)
            }
        }
    }

    companion object {
        fun evaluate(predicate: FactPredicate, facts: Map<String, String>): PredicateResult = when (predicate) {
            is FactPredicate.Equals -> {
                val actual = facts[predicate.key] ?: return PredicateResult.UNKNOWN
                if (actual == predicate.expected) PredicateResult.PASS else PredicateResult.FAIL
            }
            is FactPredicate.NotEquals -> {
                val actual = facts[predicate.key] ?: return PredicateResult.UNKNOWN
                if (actual != predicate.forbidden) PredicateResult.PASS else PredicateResult.FAIL
            }
            is FactPredicate.Present -> if (predicate.key in facts) PredicateResult.PASS else PredicateResult.FAIL
            is FactPredicate.Absent -> if (predicate.key !in facts) PredicateResult.PASS else PredicateResult.FAIL
            is FactPredicate.AllOf -> {
                if (predicate.predicates.isEmpty()) return PredicateResult.UNKNOWN
                val results = predicate.predicates.map { evaluate(it, facts) }
                when {
                    PredicateResult.FAIL in results -> PredicateResult.FAIL
                    PredicateResult.UNKNOWN in results -> PredicateResult.UNKNOWN
                    else -> PredicateResult.PASS
                }
            }
            is FactPredicate.AnyOf -> {
                if (predicate.predicates.isEmpty()) return PredicateResult.UNKNOWN
                val results = predicate.predicates.map { evaluate(it, facts) }
                when {
                    PredicateResult.PASS in results -> PredicateResult.PASS
                    PredicateResult.UNKNOWN in results -> PredicateResult.UNKNOWN
                    else -> PredicateResult.FAIL
                }
            }
        }

        /** Detects cyclic `dependsOn` references across a set of declarative check definitions. */
        fun hasCycle(definitions: List<DeclarativeCheckSpec>): Boolean {
            val graph = definitions.associate { it.spec.id to it.dependsOn }
            val visiting = mutableSetOf<String>()
            val visited = mutableSetOf<String>()

            fun dfs(id: String): Boolean {
                if (id in visited) return false
                if (!visiting.add(id)) return true
                for (dep in graph[id].orEmpty()) {
                    if (dep in graph && dfs(dep)) return true
                }
                visiting.remove(id)
                visited.add(id)
                return false
            }

            return graph.keys.any(::dfs)
        }
    }
}
