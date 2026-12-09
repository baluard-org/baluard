package app.baluard.mobile.platform

actual class SupporterBannerPrefs actual constructor() {
    private val d = sharedUserDefaults()

    actual fun hasCompletedFirstManualSync(): Boolean =
        d.boolForKey(KEY_FIRST_SYNC)

    actual fun markFirstManualSyncCompleted() {
        d.setBool(true, forKey = KEY_FIRST_SYNC)
    }

    actual fun lastDismissedEpochMs(): Long =
        (d.objectForKey(KEY_DISMISSED_MS) as? Long) ?: 0L

    actual fun markDismissed(epochMs: Long) {
        d.setObject(epochMs, forKey = KEY_DISMISSED_MS)
    }

    private companion object {
        const val KEY_FIRST_SYNC = "supporterFirstManualSyncDone"
        const val KEY_DISMISSED_MS = "supporterBannerDismissedMs"
    }
}
