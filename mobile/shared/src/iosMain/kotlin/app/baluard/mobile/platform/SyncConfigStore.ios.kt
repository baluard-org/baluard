package app.baluard.mobile.platform

import app.baluard.mobile.sync.SyncConfig

/**
 * iOS `actual` for [SyncConfigStore] backed by shared App Group `NSUserDefaults`.
 */
actual class SyncConfigStore actual constructor() {
    private val d = sharedUserDefaults()

    actual fun load(): SyncConfig {
        val defaults = SyncConfig()
        return SyncConfig(
            syncOnUnlock = readBool(KEY_SYNC_ON_UNLOCK, defaults.syncOnUnlock),
            syncAfterChange = readBool(KEY_SYNC_AFTER_CHANGE, defaults.syncAfterChange),
            syncOnForeground = readBool(KEY_SYNC_ON_FOREGROUND, defaults.syncOnForeground),
            backgroundSyncEnabled = readBool(KEY_BG_ENABLED, defaults.backgroundSyncEnabled),
            backgroundIntervalMinutes = readInt(KEY_BG_INTERVAL, defaults.backgroundIntervalMinutes),
            wifiOnly = readBool(KEY_WIFI_ONLY, defaults.wifiOnly),
            offlineRetryForegroundSecs = readInt(KEY_OFFLINE_RETRY, defaults.offlineRetryForegroundSecs),
        )
    }

    actual fun save(config: SyncConfig) {
        d.setBool(config.syncOnUnlock, forKey = KEY_SYNC_ON_UNLOCK)
        d.setBool(config.syncAfterChange, forKey = KEY_SYNC_AFTER_CHANGE)
        d.setBool(config.syncOnForeground, forKey = KEY_SYNC_ON_FOREGROUND)
        d.setBool(config.backgroundSyncEnabled, forKey = KEY_BG_ENABLED)
        d.setObject(config.backgroundIntervalMinutes.toLong(), forKey = KEY_BG_INTERVAL)
        d.setBool(config.wifiOnly, forKey = KEY_WIFI_ONLY)
        d.setObject(config.offlineRetryForegroundSecs.toLong(), forKey = KEY_OFFLINE_RETRY)
    }

    private fun readBool(key: String, fallback: Boolean): Boolean =
        if (d.objectForKey(key) == null) fallback else d.boolForKey(key)

    private fun readInt(key: String, fallback: Int): Int =
        (d.objectForKey(key) as? Long)?.toInt() ?: fallback

    private companion object {
        const val KEY_SYNC_ON_UNLOCK = "syncOnUnlock"
        const val KEY_SYNC_AFTER_CHANGE = "syncAfterChange"
        const val KEY_SYNC_ON_FOREGROUND = "syncOnForeground"
        const val KEY_BG_ENABLED = "backgroundSyncEnabled"
        const val KEY_BG_INTERVAL = "backgroundIntervalMinutes"
        const val KEY_WIFI_ONLY = "syncWifiOnly"
        const val KEY_OFFLINE_RETRY = "offlineRetryForegroundSecs"
    }
}
