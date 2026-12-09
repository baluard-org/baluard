package app.baluard.mobile.platform

/**
 * Device-local state for the Home supporter milestone and 30-day banner.
 * Never synced into the vault.
 */
expect class SupporterBannerPrefs() {
    fun hasCompletedFirstManualSync(): Boolean
    fun markFirstManualSyncCompleted()
    fun lastDismissedEpochMs(): Long
    fun markDismissed(epochMs: Long)
}
