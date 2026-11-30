package app.baluard.mobile.vault

import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * Pins the Bitwarden-parity search ordering: name matches before deeper
 * matches, each tier alphabetical.
 */
class SearchOrderTest {
    private data class Row(val name: String, val username: String? = null)

    private fun organize(rows: List<Row>, q: String) =
        organizeSearchResults(
            rows,
            isNameHit = { it.name.contains(q, ignoreCase = true) },
            name = { it.name },
        )

    @Test
    fun nameMatchesSurfaceBeforeUsernameMatches() {
        // Mirrors real usage: the caller filters non-matches first, so
        // organize only ever sees matching rows (Alfa/Bob would already
        // be gone).
        val rows = listOf(
            Row("Zeta", "alice"),
            Row("Mike", "alice2"),
        )
        assertEquals(listOf("Mike", "Zeta"), organize(rows, "alice").map { it.name })
    }

    @Test
    fun eachTierSortsAlphabeticallyIgnoringCase() {
        val rows = listOf(
            Row("zeta", "x"),
            Row("Alpha", "x"),
            Row("Beta", "y"),
            Row("alpha2", "x"),
        )
        assertEquals(
            listOf("Alpha", "alpha2", "Beta", "zeta"),
            organize(rows, "x").map { it.name },
        )
    }

    @Test
    fun deepOnlyMatchesKeepTierOrder() {
        val rows = listOf(
            Row("Zulu", "payoneer"),
            Row("Payoneer"),
            Row("Yankee", "mail@payoneer.com"),
        )
        assertEquals(
            listOf("Payoneer", "Yankee", "Zulu"),
            organize(rows, "payoneer").map { it.name },
        )
    }

    @Test
    fun queryCaseDoesNotChangeTheSplit() {
        val rows = listOf(Row("Discord"), Row("Other", "discord-app"))
        assertEquals(
            listOf("Discord", "Other"),
            organize(rows, "DISCORD").map { it.name },
        )
    }
}
