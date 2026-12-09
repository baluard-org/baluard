package app.baluard.mobile.monetization

const val SUPPORTER_BANNER_INTERVAL_MS: Long = 30L * 24L * 60L * 60L * 1000L

/**
 * Decides whether the non-blocking Home supporter banner should appear.
 * Shown only to non-supporter users after their first successful manual sync,
 * and repeated at most once every 30 days after dismissal.
 */
fun shouldShowSupporterBanner(
    isSupporter: Boolean,
    firstManualSyncDone: Boolean,
    lastDismissedEpochMs: Long,
    nowEpochMs: Long,
): Boolean {
    if (isSupporter || !firstManualSyncDone) return false
    if (lastDismissedEpochMs <= 0L || lastDismissedEpochMs > nowEpochMs) return true
    return (nowEpochMs - lastDismissedEpochMs) >= SUPPORTER_BANNER_INTERVAL_MS
}
