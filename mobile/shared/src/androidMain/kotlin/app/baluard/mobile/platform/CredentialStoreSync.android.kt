package app.baluard.mobile.platform

import app.baluard.mobile.MobileVaultInterface

actual object CredentialStoreSync {
    actual suspend fun refresh(vault: MobileVaultInterface) = Unit
    actual suspend fun onVaultLocked(biometricEnrolled: Boolean) = Unit
    actual suspend fun onAppForeground() = Unit
    actual fun isStoreEnabled(onResult: (Boolean) -> Unit) = onResult(false)
}
