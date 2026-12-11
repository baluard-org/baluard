package app.baluard.mobile.sync

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull

private val KNOWN_HOSTS = mapOf(
    "github.com" to "GitHub",
    "gitlab.com" to "GitLab",
    "bitbucket.org" to "Bitbucket",
    "codeberg.org" to "Codeberg",
)

/**
 * Formats a Git remote URL into a compact `"Provider · owner/repo"` label for
 * the Sync overview card, matching desktop `SyncTab.jsx`.
 */
fun formatGitRemoteDetail(remoteUrl: String?): String? {
    val raw = remoteUrl?.trim().orEmpty()
    if (raw.isEmpty()) return null

    val (host, path) = parseHostAndPath(raw) ?: return null
    val cleanHost = host.substringAfterLast('@').substringBefore(':').lowercase()
    val provider = KNOWN_HOSTS[cleanHost] ?: cleanHost.takeIf { it.isNotEmpty() }
    val repoPath = path.trim('/').removeSuffix(".git").trim('/')

    val parts = buildList {
        if (!provider.isNullOrEmpty()) add(provider)
        if (repoPath.isNotEmpty()) add(repoPath)
    }
    return parts.takeIf { it.isNotEmpty() }?.joinToString(" \u00B7 ")
}

private fun parseHostAndPath(raw: String): Pair<String, String>? {
    val schemeIdx = raw.indexOf("://")
    if (schemeIdx >= 0) {
        val afterScheme = raw.substring(schemeIdx + 3)
        val slashIdx = afterScheme.indexOf('/')
        return if (slashIdx >= 0) {
            afterScheme.substring(0, slashIdx) to afterScheme.substring(slashIdx + 1)
        } else {
            afterScheme to ""
        }
    }
    val colonIdx = raw.indexOf(':')
    if (colonIdx > 0) {
        return raw.substring(0, colonIdx) to raw.substring(colonIdx + 1)
    }
    return null
}

/**
 * Extracts `running` from `repo.p2pStatus(vault)` JSON, returning false when
 * unavailable or malformed.
 */
fun parseP2pRunning(p2pStatusJson: String?): Boolean {
    if (p2pStatusJson.isNullOrBlank()) return false
    return runCatching {
        val obj = Json.parseToJsonElement(p2pStatusJson) as? JsonObject ?: return false
        (obj["running"] as? JsonPrimitive)?.booleanOrNull ?: false
    }.getOrDefault(false)
}
