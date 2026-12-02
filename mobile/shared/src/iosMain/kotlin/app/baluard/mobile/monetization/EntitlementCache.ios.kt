package app.baluard.mobile.monetization

import app.baluard.mobile.platform.sharedUserDefaults

private const val KEY = "monetization"

/**
 * Entitlement cache over App Group [NSUserDefaults] so the main app and the
 * `BaluardAutoFill` extension agree on one persisted entitlement.
 */
fun iosEntitlementCache(): EntitlementCache = object : EntitlementCache {

    override fun load(): CachedEntitlement? =
        sharedUserDefaults().stringForKey(KEY)?.let(EntitlementCacheCodec::decode)

    override fun save(value: CachedEntitlement?) {
        val defaults = sharedUserDefaults()
        if (value == null) {
            defaults.removeObjectForKey(KEY)
            return
        }
        defaults.setObject(EntitlementCacheCodec.encode(value), forKey = KEY)
    }
}
