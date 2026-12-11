package app.baluard.mobile.sync

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SyncModeSummaryTest {

    @Test
    fun formatGitRemoteDetail_formatsKnownHttpsProviders() {
        assertEquals(
            "GitHub \u00B7 user/vault",
            formatGitRemoteDetail("https://github.com/user/vault.git"),
        )
        assertEquals(
            "Codeberg \u00B7 alice/secrets",
            formatGitRemoteDetail("https://codeberg.org/alice/secrets/"),
        )
    }

    @Test
    fun formatGitRemoteDetail_formatsSshAndScpUrls() {
        assertEquals(
            "GitLab \u00B7 org/team-vault",
            formatGitRemoteDetail("git@gitlab.com:org/team-vault.git"),
        )
        assertEquals(
            "Bitbucket \u00B7 team/repo",
            formatGitRemoteDetail("ssh://git@bitbucket.org/team/repo.git"),
        )
    }

    @Test
    fun formatGitRemoteDetail_fallsBackToCustomHostAndNullOnBlank() {
        assertEquals(
            "git.example.com \u00B7 user/vault",
            formatGitRemoteDetail("https://git.example.com/user/vault.git"),
        )
        assertNull(formatGitRemoteDetail(null))
        assertNull(formatGitRemoteDetail(""))
        assertNull(formatGitRemoteDetail("   "))
    }

    @Test
    fun parseP2pRunning_parsesBooleanAndHandlesInvalidJson() {
        assertTrue(parseP2pRunning("""{"enabled":true,"running":true,"node_id":"abc","peers":[]}"""))
        assertFalse(parseP2pRunning("""{"enabled":true,"running":false}"""))
        assertFalse(parseP2pRunning(null))
        assertFalse(parseP2pRunning(""))
        assertFalse(parseP2pRunning("not-json"))
    }
}
