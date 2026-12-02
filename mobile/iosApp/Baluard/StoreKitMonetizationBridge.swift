import Foundation
import StoreKit
@preconcurrency import BaluardShared

/// StoreKit 2 backend for `Entitlements` (ADR 0102).
final class StoreKitMonetizationBridge: NSObject, IosMonetizationBridge {
    static let shared = StoreKitMonetizationBridge()

    private let productId = MonetizationKt.SUBSCRIPTION_PRODUCT_ID
    private var updatesTask: Task<Void, Never>?

    private override init() {
        super.init()
        updatesTask = Task.detached(priority: .utility) { [productId] in
            for await verification in Transaction.updates {
                guard case .verified(let transaction) = verification else { continue }
                await transaction.finish()
                if transaction.productID == productId {
                    _ = try? await Entitlements.shared.refresh()
                }
            }
        }
    }

    deinit {
        updatesTask?.cancel()
    }

    func queryEntitlement() async throws -> IosStoreQueryResult {
        for await verification in Transaction.currentEntitlements {
            guard case .verified(let transaction) = verification else { continue }
            guard transaction.productID == productId else { continue }
            guard transaction.revocationDate == nil else { continue }
            if let expiration = transaction.expirationDate, expiration <= Date() {
                continue
            }

            let willRenew = await resolveWillRenew(for: transaction)
            if isIntroductoryOffer(transaction), let expiration = transaction.expirationDate {
                let endsAtMs = Int64(expiration.timeIntervalSince1970 * 1000.0)
                return IosStoreQueryResult.companion.trialActive(
                    endsAtEpochMs: endsAtMs,
                    willRenew: willRenew
                )
            }
            return IosStoreQueryResult.companion.purchased(willRenew: willRenew)
        }
        return IosStoreQueryResult.companion.nothingActive()
    }

    func purchaseSubscription() async throws -> IosPurchaseResult {
        do {
            let products = try await Product.products(for: [productId])
            NSLog("StoreKitMonetizationBridge: products.count=%d for id=%@", products.count, productId)
            guard let product = products.first else {
                return IosPurchaseResult.companion.unavailable()
            }

            let result = try await product.purchase()
            switch result {
            case .success(let verification):
                switch verification {
                case .verified(let transaction):
                    await transaction.finish()
                    return IosPurchaseResult.companion.purchased()
                case .unverified(_, let error):
                    return IosPurchaseResult.companion.error(message: error.localizedDescription)
                }
            case .pending:
                return IosPurchaseResult.companion.pending()
            case .userCancelled:
                return IosPurchaseResult.companion.cancelled()
            @unknown default:
                return IosPurchaseResult.companion.unavailable()
            }
        } catch StoreKitError.userCancelled {
            return IosPurchaseResult.companion.cancelled()
        } catch StoreKitError.networkError,
                StoreKitError.notAvailableInStorefront,
                StoreKitError.notEntitled {
            NSLog("StoreKitMonetizationBridge: unavailable StoreKitError")
            return IosPurchaseResult.companion.unavailable()
        } catch {
            NSLog("StoreKitMonetizationBridge: error=%@", error.localizedDescription)
            return IosPurchaseResult.companion.error(message: error.localizedDescription)
        }
    }

    private func resolveWillRenew(for transaction: Transaction) async -> Bool {
        guard let status = await transaction.subscriptionStatus else {
            return false
        }
        guard case .verified(let renewalInfo) = status.renewalInfo else {
            return false
        }
        return renewalInfo.willAutoRenew
    }

    private func isIntroductoryOffer(_ transaction: Transaction) -> Bool {
        if #available(iOS 17.2, *) {
            return transaction.offer?.type == .introductory
        }
        return transaction.offerType == .introductory
    }
}
