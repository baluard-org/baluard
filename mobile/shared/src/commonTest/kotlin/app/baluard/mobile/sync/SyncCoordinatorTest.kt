package app.baluard.mobile.sync

import kotlinx.coroutines.test.runTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import app.baluard.mobile.monetization.CachedEntitlement
import app.baluard.mobile.monetization.EntitlementPhase
import app.baluard.mobile.monetization.Entitlements
import app.baluard.mobile.monetization.MemoryEntitlementCache
import app.baluard.mobile.monetization.MonetizationStore
import app.baluard.mobile.monetization.PurchaseOutcome
import app.baluard.mobile.monetization.StoreQuery

private object UnlockedTestStore : MonetizationStore {
    override suspend fun query() = StoreQuery.Purchased(willRenew = true)
    override suspend fun purchase() = PurchaseOutcome.Unavailable
}

private object LockedTestStore : MonetizationStore {
    override suspend fun query() = StoreQuery.NothingActive
    override suspend fun purchase() = PurchaseOutcome.Unavailable
}

/** B3: config gating maps lifecycle events onto the FFI event surface. */
class SyncCoordinatorTest {

    @BeforeTest
    fun unlockGates() {
        // The coordinator reads the entitlement per event (ADR 0102); the
        // shared Entitlements singleton must carry an unlocked cache for the
        // config-gating tests below to exercise their intended paths.
        Entitlements.initialize(
            UnlockedTestStore,
            MemoryEntitlementCache().apply { save(CachedEntitlement(EntitlementPhase.Unlocked)) },
        )
    }

    @Test
    fun lockedEntitlementSkipsAutoSyncButAllowsManualSyncNow() = runTest {
        Entitlements.initialize(
            LockedTestStore,
            MemoryEntitlementCache().apply { save(CachedEntitlement(EntitlementPhase.Locked)) },
        )
        val vault = StubVault()
        val sync = SyncCoordinator(isMeteredNetwork = { false })
        sync.onUnlock(vault)
        sync.onForeground(vault)
        sync.onBackground(vault)
        sync.offlineTick(vault)
        sync.syncNow(vault)
        assertEquals(listOf("syncNow"), vault.calls)
    }

    @Test
    fun defaultsCallEveryEvent() = runTest {
        val vault = StubVault()
        val sync = SyncCoordinator(isMeteredNetwork = { false })
        sync.onUnlock(vault)
        sync.onForeground(vault)
        sync.onBackground(vault)
        sync.syncNow(vault)
        sync.offlineTick(vault)
        assertEquals(
            listOf(
                "syncOnUnlock", "syncOnForeground",
                "syncOnBackground", "syncNow", "syncOfflineTick",
            ),
            vault.calls,
        )
    }

    @Test
    fun disabledGatesSkipTheirEvent() = runTest {
        val vault = StubVault()
        val sync = SyncCoordinator(
            SyncConfig(syncOnUnlock = false, syncAfterChange = false, syncOnForeground = false),
            isMeteredNetwork = { false },
        )
        sync.onUnlock(vault)
        sync.onForeground(vault)
        // onBackground is not gated by the sync event toggles.
        sync.onBackground(vault)
        assertEquals(listOf("syncOnBackground"), vault.calls)
    }

    @Test
    fun defaultConfigSyncsOnMeteredNetwork() = runTest {
        val vault = StubVault()
        val sync = SyncCoordinator(isMeteredNetwork = { true })
        sync.onUnlock(vault)
        sync.onForeground(vault)
        sync.onBackground(vault)
        sync.offlineTick(vault)
        assertEquals(
            listOf("syncOnUnlock", "syncOnForeground", "syncOnBackground", "syncOfflineTick"),
            vault.calls,
        )
    }

    @Test
    fun wifiOnlySkipsAutomaticEventsOnMeteredNetwork() = runTest {
        val vault = StubVault()
        val sync = SyncCoordinator(
            SyncConfig(wifiOnly = true),
            isMeteredNetwork = { true },
        )
        sync.onUnlock(vault)
        sync.onForeground(vault)
        sync.offlineTick(vault)
        sync.onBackground(vault)
        // Explicit gestures are never network-gated.
        sync.syncNow(vault)
        assertEquals(listOf("syncNow"), vault.calls)
    }

    @Test
    fun statusProxiesVault() = runTest {
        val vault = StubVault()
        val status = SyncCoordinator(isMeteredNetwork = { false }).status(vault)
        assertTrue(status.active)
        assertEquals("idle", status.state)
    }
}
