package app.baluard.mobile.platform

import kotlinx.cinterop.ExperimentalForeignApi
import platform.AuthenticationServices.ASCredentialIdentityStore
import platform.AuthenticationServices.ASSettingsHelper
import platform.darwin.DISPATCH_TIME_NOW
import platform.darwin.dispatch_async
import platform.darwin.dispatch_get_main_queue
import platform.darwin.dispatch_semaphore_create
import platform.darwin.dispatch_semaphore_signal
import platform.darwin.dispatch_semaphore_wait
import kotlin.concurrent.Volatile

actual object AutofillRole {
    @Volatile
    private var cachedEnabled: Boolean = false

    actual fun isSupported(): Boolean = true

    @OptIn(ExperimentalForeignApi::class)
    actual fun isEnabled(): Boolean {
        val semaphore = dispatch_semaphore_create(0)
        ASCredentialIdentityStore.sharedStore.getCredentialIdentityStoreStateWithCompletion { state ->
            cachedEnabled = state?.isEnabled() == true
            dispatch_semaphore_signal(semaphore)
        }
        // XPC query typically completes in a few milliseconds; fall back to cached state if slow.
        dispatch_semaphore_wait(semaphore, dispatch_time_after_ms(200L))
        return cachedEnabled
    }

    actual fun requestRole() {
        dispatch_async(dispatch_get_main_queue()) {
            ASSettingsHelper.openCredentialProviderAppSettingsWithCompletionHandler { _ -> }
        }
    }
}

private fun dispatch_time_after_ms(ms: Long): platform.darwin.dispatch_time_t =
    platform.darwin.dispatch_time(DISPATCH_TIME_NOW, ms * 1_000_000L)
