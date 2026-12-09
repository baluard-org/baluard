package app.baluard.mobile.platform

actual class SupporterBannerPrefs actual constructor() {
    actual fun hasCompletedFirstManualSync(): Boolean =
        CrossProcessPrefs.read(KEY_FIRST_SYNC) == "1"

    actual fun markFirstManualSyncCompleted() {
        CrossProcessPrefs.write(KEY_FIRST_SYNC, "1")
    }

    actual fun lastDismissedEpochMs(): Long =
        CrossProcessPrefs.read(KEY_DISMISSED_MS)?.trim()?.toLongOrNull() ?: 0L

    actual fun markDismissed(epochMs: Long) {
        CrossProcessPrefs.write(KEY_DISMISSED_MS, epochMs.toString())
    }

    private companion object {
        const val KEY_FIRST_SYNC = "supporterFirstManualSyncDone"
        const val KEY_DISMISSED_MS = "supporterBannerDismissedMs"
    }
}
