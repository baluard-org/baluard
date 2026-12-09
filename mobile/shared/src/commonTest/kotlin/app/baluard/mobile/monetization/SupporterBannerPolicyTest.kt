package app.baluard.mobile.monetization

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

private const val DAY_MS = 24L * 60 * 60 * 1000L
private const val NOW = 1_794_000_000_000L

class SupporterBannerPolicyTest {

    @Test
    fun hiddenBeforeFirstManualSync() {
        assertFalse(
            shouldShowSupporterBanner(
                isSupporter = false,
                firstManualSyncDone = false,
                lastDismissedEpochMs = 0L,
                nowEpochMs = NOW,
            ),
        )
    }

    @Test
    fun shownImmediatelyAfterFirstManualSyncWhenNeverDismissed() {
        assertTrue(
            shouldShowSupporterBanner(
                isSupporter = false,
                firstManualSyncDone = true,
                lastDismissedEpochMs = 0L,
                nowEpochMs = NOW,
            ),
        )
    }

    @Test
    fun hiddenWithinThirtyDaysOfDismissal() {
        assertFalse(
            shouldShowSupporterBanner(
                isSupporter = false,
                firstManualSyncDone = true,
                lastDismissedEpochMs = NOW - 29 * DAY_MS,
                nowEpochMs = NOW,
            ),
        )
    }

    @Test
    fun shownAgainAfterThirtyDays() {
        assertTrue(
            shouldShowSupporterBanner(
                isSupporter = false,
                firstManualSyncDone = true,
                lastDismissedEpochMs = NOW - 30 * DAY_MS,
                nowEpochMs = NOW,
            ),
        )
    }

    @Test
    fun neverShownToSupporters() {
        assertFalse(
            shouldShowSupporterBanner(
                isSupporter = true,
                firstManualSyncDone = true,
                lastDismissedEpochMs = 0L,
                nowEpochMs = NOW,
            ),
        )
    }

    @Test
    fun shownWhenDeviceClockMovesBackwards() {
        assertTrue(
            shouldShowSupporterBanner(
                isSupporter = false,
                firstManualSyncDone = true,
                lastDismissedEpochMs = NOW + 5 * DAY_MS,
                nowEpochMs = NOW,
            ),
        )
    }
}
