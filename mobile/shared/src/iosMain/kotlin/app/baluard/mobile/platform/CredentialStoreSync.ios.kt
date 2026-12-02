package app.baluard.mobile.platform

import app.baluard.mobile.MobileVaultInterface
import kotlin.coroutines.resume
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.concurrent.Volatile
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import platform.AuthenticationServices.ASCredentialIdentityStore
import platform.AuthenticationServices.ASCredentialServiceIdentifier
import platform.AuthenticationServices.ASCredentialServiceIdentifierType
import platform.AuthenticationServices.ASPasskeyCredentialIdentity
import platform.AuthenticationServices.ASPasswordCredentialIdentity
import platform.AuthenticationServices.ASOneTimeCodeCredentialIdentity
import platform.Foundation.NSData
import platform.Foundation.NSThread
import platform.Foundation.create
import platform.UIKit.UIApplication
import platform.UIKit.UIApplicationState
import platform.darwin.dispatch_get_main_queue
import platform.darwin.dispatch_sync
import platform.objc.objc_getClass

/**
 * iOS `actual` for [CredentialStoreSync] backed by `ASCredentialIdentityStore`.
 *
 * Lock-time retention policy: when biometric unlock is enrolled, identities stay
 * in the OS store so QuickType and `BaluardAutoFill` can offer them and unlock
 * via Keychain KEK (`unlock_with_kek`). When biometrics are not enrolled,
 * locking clears the OS store so no domain/username hints remain exposed.
 *
 * All store writes are skipped while the app is backgrounded: the identity-store
 * daemon rejects them with ASCredentialIdentityStoreErrorDomain Code 0
 * (InternalError). Foreground triggers (`ON_START`, unlock, mutations) re-sync.
 */
@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class, ExperimentalEncodingApi::class)
actual object CredentialStoreSync {
    private val json = Json { ignoreUnknownKeys = true }

    @Volatile
    private var pendingClear = false

    /**
     * Flushes a lock-time clear that was skipped because the app was
     * backgrounded when the lock fired. Android's actual is a no-op because
     * its autofill queries on demand.
     */
    actual suspend fun onAppForeground() {
        // Keep the flag until the write can actually run: ON_START can fire
        // while the system still reports the app as backgrounded.
        if (!pendingClear || !isAppForeground()) return
        pendingClear = false
        removeAllIdentities()
    }

    actual suspend fun refresh(vault: MobileVaultInterface) {
        if (!isAppForeground()) {
            platformLogE("CredentialStoreSync", "skip replace: app backgrounded, deferring to next foreground sync")
            return
        }
        val metas = runCatching { vault.listCiphers() }.getOrNull() ?: return
        val identities = mutableListOf<Any>()

        for (meta in metas) {
            if (meta.cipherType != "login" || meta.archived) continue
            val wire = runCatching { vault.getCipher(meta.id, decrypt = false) }.getOrNull() ?: continue
            val root = runCatching { json.parseToJsonElement(wire).jsonObject }.getOrNull() ?: continue
            val user = meta.username ?: (root["username"] as? JsonPrimitive)?.content ?: ""

            val uris = (root["uris"] as? JsonArray).orEmpty()
                .mapNotNull { (it as? JsonObject)?.get("uri") }
                .mapNotNull { (it as? JsonPrimitive)?.content }
                .filter { it.isNotBlank() }

            for (rawUri in uris) {
                val isUrl = rawUri.contains("://")
                val idType = if (isUrl) {
                    ASCredentialServiceIdentifierType.ASCredentialServiceIdentifierTypeURL
                } else {
                    ASCredentialServiceIdentifierType.ASCredentialServiceIdentifierTypeDomain
                }
                val serviceId = ASCredentialServiceIdentifier(
                    identifier = rawUri,
                    type = idType,
                )
                identities += ASPasswordCredentialIdentity.identityWithServiceIdentifier(
                    serviceIdentifier = serviceId,
                    user = user,
                    recordIdentifier = meta.id,
                )
            }

            val passkeys = (root["fido2_credentials"] as? JsonArray).orEmpty()
            for (cred in passkeys) {
                val obj = cred as? JsonObject ?: continue
                fun str(key: String) = (obj[key] as? JsonPrimitive)?.content
                if (str("private_key_missing") == "true") continue
                val rpId = str("rp_id")?.takeIf { it.isNotBlank() } ?: continue
                val credIdB64 = str("credential_id")?.takeIf { it.isNotBlank() } ?: continue
                val credIdBytes = decodeBase64UrlOrStandard(credIdB64) ?: continue
                val userHandleBytes = str("user_handle")
                    ?.let(::decodeBase64UrlOrStandard)
                    ?: ByteArray(0)
                val pkUser = str("user_name")?.takeIf { it.isNotBlank() } ?: user

                identities += ASPasskeyCredentialIdentity.identityWithRelyingPartyIdentifier(
                    relyingPartyIdentifier = rpId,
                    userName = pkUser,
                    credentialID = credIdBytes.toNSData(),
                    userHandle = userHandleBytes.toNSData(),
                    recordIdentifier = "${meta.id}:$credIdB64",
                )
            }

            if (isIos18OrLater()) {
                val totpUri = (root["totp"] as? JsonPrimitive)?.content
                if (!totpUri.isNullOrBlank() && uris.isNotEmpty()) {
                    val label = if (user.isBlank()) meta.name else "${meta.name} ($user)"
                    for (otpUri in uris) {
                        identities += ASOneTimeCodeCredentialIdentity(
                            serviceIdentifier = ASCredentialServiceIdentifier(
                                identifier = otpUri,
                                type = if (otpUri.contains("://")) {
                                    ASCredentialServiceIdentifierType.ASCredentialServiceIdentifierTypeURL
                                } else {
                                    ASCredentialServiceIdentifierType.ASCredentialServiceIdentifierTypeDomain
                                },
                            ),
                            label = label,
                            recordIdentifier = meta.id,
                        )
                    }
                }
            }
        }

        replaceIdentities(identities)
    }

    actual suspend fun onVaultLocked(biometricEnrolled: Boolean) {
        if (biometricEnrolled) return
        if (!isAppForeground()) {
            // The daemon rejects identity-store writes from the background;
            // retry the clear at the next foreground so no hints linger.
            pendingClear = true
            return
        }
        removeAllIdentities()
    }

    actual fun isStoreEnabled(onResult: (Boolean) -> Unit) {
        ASCredentialIdentityStore.sharedStore.getCredentialIdentityStoreStateWithCompletion { state ->
            onResult(state?.isEnabled() == true)
        }
    }

    private suspend fun removeAllIdentities() {
        suspendCancellableCoroutine<Unit> { cont ->
            ASCredentialIdentityStore.sharedStore.removeAllCredentialIdentitiesWithCompletion { _, _ ->
                cont.resume(Unit)
            }
        }
    }

    private suspend fun replaceIdentities(identities: List<Any>) {
        suspendCancellableCoroutine<Unit> { cont ->
            ASCredentialIdentityStore.sharedStore.replaceCredentialIdentitiesWithIdentities(identities) { _, error ->
                if (error != null) platformLogE("CredentialStoreSync", "replace identities failed: ${error.localizedDescription}")
                cont.resume(Unit)
            }
        }
    }

    private fun decodeBase64UrlOrStandard(input: String): ByteArray? =
        runCatching { Base64.UrlSafe.decode(input.trimEnd('=')) }.getOrNull()
            ?: runCatching { Base64.Default.decode(input) }.getOrNull()

    // applicationState is main-thread-only; hop over when called from a worker.
    private fun isAppForeground(): Boolean {
        if (NSThread.isMainThread) {
            return UIApplication.sharedApplication.applicationState != UIApplicationState.UIApplicationStateBackground
        }
        var foreground = false
        dispatch_sync(dispatch_get_main_queue()) {
            foreground = UIApplication.sharedApplication.applicationState != UIApplicationState.UIApplicationStateBackground
        }
        return foreground
    }

    // ASOneTimeCodeCredentialIdentity is iOS 18+; probing the ObjC class is the
    // reliable availability gate (constructing a missing class crashes).
    private fun isIos18OrLater(): Boolean =
        objc_getClass("ASOneTimeCodeCredentialIdentity") != null

    private fun ByteArray.toNSData(): NSData {
        if (isEmpty()) return NSData()
        return usePinned { pinned ->
            NSData.create(bytes = pinned.addressOf(0), length = size.toULong())
        }
    }
}
