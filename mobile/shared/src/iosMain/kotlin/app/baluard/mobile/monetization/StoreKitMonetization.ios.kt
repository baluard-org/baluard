package app.baluard.mobile.monetization

/**
 * Swift-constructible StoreKit 2 entitlement query result.
 */
class IosStoreQueryResult private constructor(
    private val kind: Kind,
    private val endsAtEpochMs: Long = 0L,
    private val willRenew: Boolean = false,
) {
    private enum class Kind { Purchased, TrialActive, NothingActive, Unavailable }

    internal fun toStoreQuery(): StoreQuery = when (kind) {
        Kind.Purchased -> StoreQuery.Purchased(willRenew = willRenew)
        Kind.TrialActive -> StoreQuery.TrialActive(endsAtEpochMs = endsAtEpochMs, willRenew = willRenew)
        Kind.NothingActive -> StoreQuery.NothingActive
        Kind.Unavailable -> StoreQuery.Unavailable
    }

    companion object {
        fun purchased(willRenew: Boolean) =
            IosStoreQueryResult(Kind.Purchased, willRenew = willRenew)

        fun trialActive(endsAtEpochMs: Long, willRenew: Boolean) =
            IosStoreQueryResult(Kind.TrialActive, endsAtEpochMs = endsAtEpochMs, willRenew = willRenew)

        fun nothingActive() = IosStoreQueryResult(Kind.NothingActive)

        fun unavailable() = IosStoreQueryResult(Kind.Unavailable)
    }
}

/**
 * Swift-constructible StoreKit 2 purchase outcome.
 */
class IosPurchaseResult private constructor(
    private val kind: Kind,
    private val message: String = "",
) {
    private enum class Kind { Purchased, Pending, Cancelled, Unavailable, Error }

    internal fun toPurchaseOutcome(): PurchaseOutcome = when (kind) {
        Kind.Purchased -> PurchaseOutcome.Purchased
        Kind.Pending -> PurchaseOutcome.Pending
        Kind.Cancelled -> PurchaseOutcome.Cancelled
        Kind.Unavailable -> PurchaseOutcome.Unavailable
        Kind.Error -> PurchaseOutcome.Error(message)
    }

    companion object {
        fun purchased() = IosPurchaseResult(Kind.Purchased)
        fun pending() = IosPurchaseResult(Kind.Pending)
        fun cancelled() = IosPurchaseResult(Kind.Cancelled)
        fun unavailable() = IosPurchaseResult(Kind.Unavailable)
        fun error(message: String) = IosPurchaseResult(Kind.Error, message = message)
    }
}

/**
 * Implemented in Swift (`StoreKitMonetizationBridge.swift`) using StoreKit 2.
 */
interface IosMonetizationBridge {
    suspend fun queryEntitlement(): IosStoreQueryResult
    suspend fun purchaseSubscription(): IosPurchaseResult
}

private class IosStoreKitStore(
    private val bridge: IosMonetizationBridge,
) : MonetizationStore {
    override val isPaidStore: Boolean = true

    override suspend fun query(): StoreQuery = bridge.queryEntitlement().toStoreQuery()

    override suspend fun purchase(): PurchaseOutcome = bridge.purchaseSubscription().toPurchaseOutcome()
}

object IosMonetizationRegistry {
    fun register(bridge: IosMonetizationBridge) {
        Entitlements.initialize(
            store = IosStoreKitStore(bridge),
            cache = iosEntitlementCache(),
        )
    }
}
