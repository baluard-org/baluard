package app.baluard.mobile.platform

/**
 * URI scraping for the accessibility fill tile (plan A1/D10, Bitwarden's
 * BrowserUtil reduced to a starter table). Browsers expose the address bar
 * as an EditText with a known resource id; everything else is matched as
 * `androidapp://<package>`. Pure Kotlin so androidUnitTest can drive it.
 */
object A11yUri {

    /** Address-bar resource-id suffixes of the browsers we recognize. */
    private val URL_BAR_NAMES = setOf(
        // Chromium family (Chrome, Chromium, Brave, Edge, Vivaldi)
        "url_bar",
        // Firefox family (Fenix/Mozac toolbar) - also GeckoView url_bar
        "mozac_browser_toolbar_url_view",
        // Opera
        "url_field",
        // Samsung Internet
        "location_bar_edit_text",
    )

    /**
     * Browser packages whose URL-bar text we trust. A hostile app can name a
     * view id `url_bar` or set webDomain, so the id/name allowlists below are
     * only honored for these packages; everything else fills as
     * androidapp:// and rides the app-trust prompt.
     */
    private val BROWSER_PACKAGES = setOf(
        "com.android.chrome", "com.chrome.beta", "com.chrome.canary", "com.chrome.dev",
        "com.android.browser", "org.mozilla.firefox", "org.mozilla.firefox_beta",
        "org.mozilla.fenix", "org.mozilla.focus", "com.microsoft.emmx",
        "com.opera.browser", "com.opera.mini.android", "com.brave.browser",
        "com.brave.browser_beta", "com.brave.browser_nightly",
        "com.duckduckgo.mobile.android", "com.sec.android.app.sbrowser",
        "com.vivaldi.browser", "com.kiwibrowser.browser", "org.torproject.torbrowser",
        "com.heytap.browser", "com.lenovo.browser", "mark.via.gp", "com.flash.locator",
    )

    fun isBrowserPackage(pkg: String?): Boolean = pkg != null && pkg in BROWSER_PACKAGES

    // BL0128: package-name membership is not peer authentication — a
    // sideloaded app can carry a known browser's package id, so the
    // name allowlist is honored only when the installed package's
    // signing certificate matches a fingerprint pinned for that
    // package (the bundled fido2 privileged lists). Browsers without
    // pinned fingerprints keep filling as androidapp://<package>
    // through the app-trust prompt instead of claiming web domains.
    private val pinnedLock = Any()
    private var pinnedCache: Map<String, Set<String>>? = null

    fun isTrustedBrowserPackage(pkg: String?, context: android.content.Context): Boolean {
        if (pkg == null || pkg !in BROWSER_PACKAGES) return false
        val pinned = pinnedBrowserFingerprints(context)[pkg] ?: return false
        val actual = signingFingerprints(context, pkg)
        return actual.any { it in pinned }
    }

    private fun pinnedBrowserFingerprints(context: android.content.Context): Map<String, Set<String>> {
        synchronized(pinnedLock) { pinnedCache?.let { return it } }
        val out = mutableMapOf<String, MutableSet<String>>()
        var complete = true
        for (asset in listOf("fido2_privileged_google.json", "fido2_privileged_community.json")) {
            val parsed = runCatching {
                val text = context.assets.open(asset).bufferedReader().use { it.readText() }
                parsePinnedFingerprints(text)
            }.getOrElse {
                platformLogE("A11yUri", "cannot load $asset", it)
                complete = false
                continue
            }
            if (parsed.isEmpty()) {
                platformLogE("A11yUri", "no pinned browsers in $asset")
                complete = false
                continue
            }
            for ((pkg, fps) in parsed) out.getOrPut(pkg) { mutableSetOf() }.addAll(fps)
        }
        // A partial parse must not stick: it would silently drop the failed asset's browsers until restart.
        if (complete) synchronized(pinnedLock) { pinnedCache = out }
        return out
    }

    /** Pure parser for the bundled privileged-app allowlists: {"apps":[{"info":{"package_name","signatures":[{"cert_fingerprint_sha256"}]}}]}. */
    internal fun parsePinnedFingerprints(text: String): Map<String, Set<String>> {
        val out = mutableMapOf<String, MutableSet<String>>()
        val apps = org.json.JSONObject(text).optJSONArray("apps") ?: return out
        for (i in 0 until apps.length()) {
            val info = apps.getJSONObject(i).optJSONObject("info") ?: continue
            val pn = info.optString("package_name").takeIf { it.isNotEmpty() } ?: continue
            val sigs = info.optJSONArray("signatures") ?: continue
            val set = out.getOrPut(pn) { mutableSetOf() }
            for (j in 0 until sigs.length()) {
                val sig = sigs.getJSONObject(j)
                // userdebug keys are public test keys; pinning them lets a sideloaded app spoof a browser.
                if (sig.optString("build") != "release") continue
                val fp = sig.optString("cert_fingerprint_sha256")
                if (fp.isNotEmpty()) set.add(fp.replace(":", "").lowercase())
            }
        }
        return out
    }

    private fun signingFingerprints(context: android.content.Context, pkg: String): Set<String> {
        val pm = context.packageManager
        return runCatching {
            if (android.os.Build.VERSION.SDK_INT >= 28) {
                val info = pm.getPackageInfo(pkg, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES)
                val signingInfo = info.signingInfo
                    ?: return@runCatching emptySet<String>()
                val chains =
                    if (signingInfo.hasMultipleSigners()) signingInfo.apkContentsSigners
                    else signingInfo.signingCertificateHistory
                chains.map { sha256Hex(it.toByteArray()) }.toSet()
            } else {
                @Suppress("DEPRECATION")
                val sigs = pm.getPackageInfo(pkg, android.content.pm.PackageManager.GET_SIGNATURES)
                    .signatures.orEmpty()
                sigs.map { sha256Hex(it.toByteArray()) }.toSet()
            }
        }.getOrDefault(emptySet())
    }

    private fun sha256Hex(bytes: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { String.format("%02x", it) }

    /** Whether [viewIdResourceName] belongs to a known browser address bar.
     *  Handles both bare idEntry names (autofill) and full view IDs (a11y). */
    fun isUrlBar(viewIdResourceName: String?): Boolean {
        if (viewIdResourceName == null) return false
        val bare = viewIdResourceName.substringAfterLast('/')
        return bare in URL_BAR_NAMES
    }

    /**
     * The scraped URI when [viewIdResourceName] is a known address bar, else
     * null (caller falls back to the package form). [text] wins over
     * [description]; Firefox appends a localized hint after a space+dot, cut
     * at the first space since URLs never contain spaces.
     */
    fun fromBrowserBar(
        viewIdResourceName: String?,
        text: String?,
        description: String?,
    ): String? {
        if (viewIdResourceName == null) return null
        if (!isUrlBar(viewIdResourceName)) return null
        return normalize(text) ?: normalize(description)
    }

    /**
     * Normalize an address-bar string into a matchable URI. A URL never
     * contains spaces, so anything after the first space (Firefox's
     * " . Search or enter address" suffix, page titles) is dropped. Scheme
     * less inputs get https://; strings without a dot are not URLs.
     */
    fun normalize(raw: String?): String? {
        val trimmed = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val candidate = trimmed.substringBefore(" ")
        if (!candidate.contains('.')) return null
        return when {
            candidate.contains("://") -> candidate
            else -> "https://$candidate"
        }
    }

    /** Native app matching target (plan D4). */
    fun forPackage(pkg: String): String = "androidapp://$pkg"
}
