package app.baluard.mobile.platform

import app.baluard.mobile.MobileVaultInterface

/**
 * Synchronizes OS credential identity stores (iOS `ASCredentialIdentityStore`)
 * with unlocked vault entries. Android queries the vault on demand in its
 * AutofillService / CredentialProviderService, so its actual is a no-op.
 */
expect object CredentialStoreSync {
    suspend fun refresh(vault: MobileVaultInterface)
    suspend fun onVaultLocked(biometricEnrolled: Boolean)
    fun isStoreEnabled(onResult: (Boolean) -> Unit)
}
