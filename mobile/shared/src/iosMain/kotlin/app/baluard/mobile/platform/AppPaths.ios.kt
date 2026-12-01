package app.baluard.mobile.platform

import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSApplicationSupportDirectory
import platform.Foundation.NSFileManager
import platform.Foundation.NSURL
import platform.Foundation.NSURLIsExcludedFromBackupKey
import platform.Foundation.NSUserDomainMask

/**
 * iOS `actual` for [AppPaths]. The vault lives under Application Support
 * (NOT Documents: that directory syncs to iCloud/iTunes backups and shows
 * in the Files app), with the vault root excluded from backups so the
 * ciphertext stays device-local.
 */
@OptIn(ExperimentalForeignApi::class)
actual object AppPaths {

    private fun appSupport(): String {
        val url = NSFileManager.defaultManager
            .URLsForDirectory(NSApplicationSupportDirectory, NSUserDomainMask)
            .firstOrNull() as? NSURL
        // Fail closed: a missing Application Support must not resolve the
        // vault against the process cwd.
        return url?.path ?: throw IllegalStateException("no Application Support directory")
    }

    internal fun filesRoot(): String = appSupport()
    internal fun vaultsRoot(): String = "${appSupport()}/vaults"
    internal fun detachedRoot(): String = "${appSupport()}/detached"

    actual fun defaultVaultPath(): String = "${appSupport()}/vault"

    actual fun vaultExists(path: String): Boolean =
        NSFileManager.defaultManager.fileExistsAtPath("$path/.baluard")

    /** Owner and repo slugified separately, matching the Android shape. */
    private fun slugify(part: String): String =
        part.lowercase().map { if (it.isLetterOrDigit()) it else '-' }
            .joinToString("").trim('-').take(48)

    actual fun nextVaultPath(owner: String, repo: String): String {
        val ownerSlug = slugify(owner)
        val repoSlug = slugify(repo)
        val slug = listOf(ownerSlug, repoSlug).filter { it.isNotEmpty() }
            .joinToString("-").ifEmpty { "vault" }
        val vaults = vaultsRoot()
        NSFileManager.defaultManager.createDirectoryAtPath(
            vaults, withIntermediateDirectories = true, attributes = null, error = null,
        )
        var candidate = "$vaults/$slug"
        var n = 2
        while (NSFileManager.defaultManager.fileExistsAtPath(candidate)) {
            candidate = "$vaults/$slug-$n"
            n += 1
        }
        return candidate
    }

    actual fun nextCreatedVaultPath(): String {
        val vaults = vaultsRoot()
        val detached = detachedRoot()
        NSFileManager.defaultManager.createDirectoryAtPath(
            vaults, withIntermediateDirectories = true, attributes = null, error = null,
        )
        var n = 2
        while (true) {
            val name = "vault-$n"
            val inVaults = NSFileManager.defaultManager.fileExistsAtPath("$vaults/$name")
            val inDetached = NSFileManager.defaultManager.fileExistsAtPath("$detached/$name")
            if (!inVaults && !inDetached) {
                return "$vaults/$name"
            }
            n += 1
        }
    }

    /** Called once at startup: keep the vault root out of iCloud/iTunes backups. */
    fun excludeVaultRootFromBackup() {
        val url = NSURL.fileURLWithPath(filesRoot())
        url.setResourceValue(
            true,
            forKey = NSURLIsExcludedFromBackupKey,
            error = null,
        )
    }
}
