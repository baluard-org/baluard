package app.baluard.mobile.onboarding

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject

internal enum class CustomUrlValidation {
    VALID,
    EMPTY,
    EMBEDDED_CREDENTIALS,
    UNSUPPORTED_SCHEME,
}

internal fun validateCustomHttpsUrl(url: String): CustomUrlValidation {
    val raw = url.trim()
    if (raw.isEmpty()) return CustomUrlValidation.EMPTY
    if (Regex("^[a-zA-Z][\\w+.-]*://[^/@]+:[^/@]*@").containsMatchIn(raw)) {
        return CustomUrlValidation.EMBEDDED_CREDENTIALS
    }
    if (raw.startsWith("https://", ignoreCase = true) || raw.startsWith("http://", ignoreCase = true)) {
        return CustomUrlValidation.VALID
    }
    return CustomUrlValidation.UNSUPPORTED_SCHEME
}

/**
 * Pure helpers for custom Git server onboarding (host extraction, slug
 * derivation, and request-time credential payload).
 */
internal fun hostFromGitUrl(url: String): String {
    val raw = url.trim()
    val afterScheme = raw.substringAfter("://", raw)
    val afterUser = afterScheme.substringAfter("@", afterScheme)
    val noPath = afterUser.substringBefore('/')
    val hostPart = if (noPath.startsWith("[")) {
        noPath.substringAfter('[').substringBefore(']')
    } else {
        noPath.substringBefore(':')
    }
    return hostPart.lowercase()
}

internal fun slugFromGitUrl(url: String): String {
    val cleaned = url.trim()
        .substringBefore('?')
        .substringBefore('#')
        .trimEnd('/')
    val afterColon = if ("://" in cleaned) cleaned else cleaned.substringAfterLast(':')
    val leaf = afterColon.substringAfterLast('/')
    val stem = leaf.removeSuffix(".git").removeSuffix(".GIT")
    val normalized = stem.lowercase()
        .replace(Regex("[^a-z0-9-]+"), "-")
        .trim('-')
    return normalized.ifEmpty { "vault" }
}

internal fun buildCustomCredentialsJson(
    url: String,
    username: String,
    token: String,
): String? {
    val u = username.trim()
    val t = token.trim()
    if (u.isEmpty() && t.isEmpty()) return null
    return buildJsonObject {
        put("host", JsonPrimitive(hostFromGitUrl(url)))
        if (t.isNotEmpty()) put("token", JsonPrimitive(t))
        if (u.isNotEmpty()) put("username", JsonPrimitive(u))
    }.toString()
}
