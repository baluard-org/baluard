package app.baluard.mobile.platform

/** Handle that stops a metered-network observer when the UI leaves composition. */
interface NetworkMonitorSubscription {
    fun close()
}

/**
 * @return true when the current network is metered (cellular in practice).
 * Automatic sync triggers are skipped while metered; explicit user gestures
 * ("Sync now", pull-to-refresh) always run.
 */
expect fun isMeteredNetwork(): Boolean

/**
 * Observe metered-network changes so the host can push live state to the
 * runtime nudge policy (ADR 0129). The callback runs on the main thread.
 */
expect fun observeMeteredNetwork(onChange: (Boolean) -> Unit): NetworkMonitorSubscription
