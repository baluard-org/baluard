package app.baluard.mobile.onboarding

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class CustomGitRemoteTest {

    @Test
    fun `hostFromGitUrl extracts bare lowercase host from HTTPS, SSH, and SCP URLs`() {
        assertEquals("git.example.com", hostFromGitUrl("https://git.example.com/user/vault.git"))
        assertEquals("git.example.com", hostFromGitUrl("ssh://git@git.example.com:2222/user/vault.git"))
        assertEquals("git.example.com", hostFromGitUrl("git@GIT.Example.COM:user/vault.git"))
        assertEquals("2001:db8::1", hostFromGitUrl("https://[2001:db8::1]:8443/user/vault.git"))
    }

    @Test
    fun `slugFromGitUrl derives normalized vault slug from URL`() {
        assertEquals("my-vault", slugFromGitUrl("https://git.example.com/user/My_Vault.git"))
        assertEquals("team-vault", slugFromGitUrl("git@git.example.com:org/team-vault.git/"))
        assertEquals("vault", slugFromGitUrl(""))
    }

    @Test
    fun `buildCustomCredentialsJson returns null when both username and token are blank`() {
        assertNull(buildCustomCredentialsJson("https://git.example.com/u/v.git", "", ""))
        assertNull(buildCustomCredentialsJson("https://git.example.com/u/v.git", "   ", "  "))
    }

    @Test
    fun `buildCustomCredentialsJson includes host, trimmed username, and trimmed token`() {
        val json = buildCustomCredentialsJson(
            url = "https://git.example.com/u/v.git",
            username = " esteban ",
            token = " pat-123 ",
        )
        assertEquals(
            """{"host":"git.example.com","token":"pat-123","username":"esteban"}""",
            json,
        )
    }

    @Test
    fun `validateCustomHttpsUrl rejects embedded credentials and non-HTTPS schemes`() {
        assertEquals(CustomUrlValidation.VALID, validateCustomHttpsUrl("https://git.example.com/u/v.git"))
        assertEquals(
            CustomUrlValidation.EMBEDDED_CREDENTIALS,
            validateCustomHttpsUrl("https://alice:secret@git.example.com/u/v.git"),
        )
        assertEquals(
            CustomUrlValidation.UNSUPPORTED_SCHEME,
            validateCustomHttpsUrl("ssh://git@git.example.com/u/v.git"),
        )
        assertEquals(
            CustomUrlValidation.UNSUPPORTED_SCHEME,
            validateCustomHttpsUrl("file:///tmp/vault"),
        )
    }
}
