package app.baluard.mobile.platform

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A11yUri: browser bar detection + normalization (plan A1). */
class A11yUriTest {

    @Test
    fun chromeUrlBarScrapesAndPrefixesScheme() {
        assertEquals(
            "https://github.com/login",
            A11yUri.fromBrowserBar(
                "com.android.chrome:id/url_bar",
                "github.com/login",
                null,
            ),
        )
    }

    @Test
    fun braveAndEdgeBarsShareTheChromeSuffix() {
        assertEquals(
            "https://example.org/a",
            A11yUri.fromBrowserBar("com.brave.browser:id/url_bar", "https://example.org/a", null),
        )
        assertEquals(
            "https://example.net",
            A11yUri.fromBrowserBar("com.microsoft.emmx:id/url_bar", null, " example.net"),
        )
    }

    @Test
    fun firefoxToolbarRecognized() {
        assertEquals(
            "https://news.site",
            A11yUri.fromBrowserBar(
                "org.mozilla.firefox:id/mozac_browser_toolbar_url_view",
                "news.site . Search or enter address",
                null,
            ),
        )
    }

    @Test
    fun unknownIdsAndTitlesRefuse() {
        assertNull(A11yUri.fromBrowserBar("com.app:id/title", "GitHub", null))
        assertNull(A11yUri.fromBrowserBar(null, "https://x.com", null))
        assertNull(A11yUri.fromBrowserBar("com.android.chrome:id/url_bar", "GitHub", null))
        assertNull(A11yUri.normalize("   "))
        assertNull(A11yUri.normalize(null))
    }

    @Test
    fun browserUrlBarTableCoversExpandedSet() {
        // Samsung Internet + Opera suffixes (device-config parity)
        assertEquals(
            "https://example.com",
            A11yUri.fromBrowserBar("com.sec.android.app.sbrowser:id/location_bar_edit_text", "example.com", null),
        )
        assertEquals(
            "https://example.com",
            A11yUri.fromBrowserBar("com.opera.browser:id/url_field", " example.com ", null),
        )
        assertEquals(
            "https://example.com",
            A11yUri.fromBrowserBar("org.mozilla.firefox:id/url_bar", "example.com", null),
        )
        assertTrue(A11yUri.isUrlBar("com.android.chrome:id/url_bar"))
        assertTrue(A11yUri.isUrlBar("org.mozilla.firefox:id/mozac_browser_toolbar_url_view"))
        assertTrue(!A11yUri.isUrlBar("com.app:id/title"))
    }

    @Test
    fun packageTargetForm() {
        assertEquals("androidapp://com.github.android", A11yUri.forPackage("com.github.android"))
    }

    @Test
    fun bundledPrivilegedAllowlistParsesAsPinnedBrowserFingerprints() {
        for (asset in listOf("fido2_privileged_google.json", "fido2_privileged_community.json")) {
            val pinned = A11yUri.parsePinnedFingerprints(findAsset(asset).readText())
            assertTrue(pinned.isNotEmpty(), "$asset parsed to no pinned packages")
        }
        val google = A11yUri.parsePinnedFingerprints(
            findAsset("fido2_privileged_google.json").readText(),
        )
        assertTrue("com.brave.browser" in google, "com.brave.browser missing from pinned allowlist")
        assertTrue(
            google.getValue("com.brave.browser").contains("9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac"),
            "Brave release fingerprint not normalized to lowercase hex",
        )
    }

    @Test
    fun braveBetaAndNightlyAreTrustedBrowserPackages() {
        assertTrue(A11yUri.isBrowserPackage("com.brave.browser_beta"))
        assertTrue(A11yUri.isBrowserPackage("com.brave.browser_nightly"))
        val google = A11yUri.parsePinnedFingerprints(
            findAsset("fido2_privileged_google.json").readText(),
        )
        assertTrue("com.brave.browser_beta" in google, "Brave beta missing from pinned allowlist")
        assertTrue("com.brave.browser_nightly" in google, "Brave nightly missing from pinned allowlist")
        assertTrue(google.getValue("com.brave.browser_beta").isNotEmpty(), "Brave beta has no fingerprint")
        assertTrue(google.getValue("com.brave.browser_nightly").isNotEmpty(), "Brave nightly has no fingerprint")
    }

    @Test
    fun malformedPrivilegedAllowlistFailsClosed() {
        assertFailsWith<org.json.JSONException> { A11yUri.parsePinnedFingerprints("not json") }
        assertFailsWith<org.json.JSONException> { A11yUri.parsePinnedFingerprints("[]") }
        assertTrue(A11yUri.parsePinnedFingerprints("{}").isEmpty())
        assertTrue(A11yUri.parsePinnedFingerprints("""{"apps":{}}""").isEmpty())
    }

    @Test
    fun parserSkipsIncompleteEntriesAndNormalizesFingerprints() {
        val parsed = A11yUri.parsePinnedFingerprints(
            """
            {"apps":[
              {"type":"android","info":{"package_name":"com.example.a","signatures":[
                {"build":"release","cert_fingerprint_sha256":"AA:BB:CC"},{"build":"release","cert_fingerprint_sha256":""}
              ]}},
              {"type":"android"},
              {"type":"android","info":{"package_name":"","signatures":[{"cert_fingerprint_sha256":"DD"}]}},
              {"type":"android","info":{"package_name":"com.example.b"}}
            ]}
            """.trimIndent(),
        )
        assertEquals(setOf("aabbcc"), parsed["com.example.a"])
        assertEquals(setOf("com.example.a"), parsed.keys)
    }

    @Test
    fun parserIgnoresUserdebugSignatures() {
        val parsed = A11yUri.parsePinnedFingerprints(
            """
            {"apps":[{"type":"android","info":{"package_name":"com.example.a","signatures":[
              {"build":"userdebug","cert_fingerprint_sha256":"AA:BB"},
              {"build":"release","cert_fingerprint_sha256":"CC:DD"}
            ]}}]}
            """.trimIndent(),
        )
        assertEquals(setOf("ccdd"), parsed["com.example.a"])
    }

    private fun findAsset(name: String): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".")
        repeat(6) {
            val d = dir ?: return@repeat
            val candidate = File(d, "mobile/androidApp/src/main/assets/$name")
            if (candidate.isFile) return candidate
            val direct = File(d, "androidApp/src/main/assets/$name")
            if (direct.isFile) return direct
            dir = d.parentFile
        }
        error("asset $name not found from ${System.getProperty("user.dir")}")
    }
}
