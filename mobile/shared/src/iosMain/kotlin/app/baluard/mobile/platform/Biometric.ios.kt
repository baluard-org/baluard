package app.baluard.mobile.platform

import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.COpaquePointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import platform.CoreCrypto.CC_SHA256
import platform.CoreCrypto.CC_SHA256_DIGEST_LENGTH
import platform.CoreFoundation.CFDictionaryAddValue
import platform.CoreFoundation.CFDictionaryCreateMutable
import platform.CoreFoundation.CFMutableDictionaryRef
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.CFTypeRef
import platform.CoreFoundation.CFTypeRefVar
import platform.CoreFoundation.kCFAllocatorDefault
import platform.CoreFoundation.kCFBooleanFalse
import platform.CoreFoundation.kCFBooleanTrue
import platform.CoreFoundation.kCFTypeDictionaryKeyCallBacks
import platform.CoreFoundation.kCFTypeDictionaryValueCallBacks
import platform.Foundation.CFBridgingRelease
import platform.Foundation.CFBridgingRetain
import platform.Foundation.NSData
import platform.Foundation.NSOperationQueue
import platform.Foundation.create
import platform.LocalAuthentication.LABiometryTypeFaceID
import platform.LocalAuthentication.LABiometryTypeNone
import platform.LocalAuthentication.LABiometryTypeTouchID
import platform.LocalAuthentication.LAContext
import platform.LocalAuthentication.LAErrorAppCancel
import platform.LocalAuthentication.LAErrorSystemCancel
import platform.LocalAuthentication.LAErrorUserCancel
import platform.LocalAuthentication.LAErrorUserFallback
import platform.LocalAuthentication.LAPolicyDeviceOwnerAuthenticationWithBiometrics
import platform.Security.SecAccessControlCreateWithFlags
import platform.Security.SecItemAdd
import platform.Security.SecItemCopyMatching
import platform.Security.SecItemDelete
import platform.Security.errSecInteractionNotAllowed
import platform.Security.errSecItemNotFound
import platform.Security.errSecSuccess
import platform.Security.errSecUserCanceled
import platform.Security.kSecAccessControlBiometryAny
import platform.Security.kSecAccessControlBiometryCurrentSet
import platform.Security.kSecAttrAccessControl
import platform.Security.kSecAttrAccessGroup
import platform.Security.kSecAttrAccessible
import platform.Security.kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
import platform.Security.kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
import platform.Security.kSecAttrAccount
import platform.Security.kSecAttrService
import platform.Security.kSecClass
import platform.Security.kSecClassGenericPassword
import platform.Security.kSecMatchLimit
import platform.Security.kSecMatchLimitOne
import platform.Security.kSecReturnAttributes
import platform.Security.kSecReturnData
import platform.Security.kSecUseAuthenticationContext
import platform.Security.kSecValueData
import platform.posix.memcpy

/**
 * Biometric Keychain policy for KEK storage.
 * [CurrentSet] invalidates the item if Face ID / Touch ID enrollment changes;
 * [Any] survives re-enrollment. Default is [CurrentSet] (fail closed).
 */
internal enum class BiometryPolicy {
    CurrentSet,
    Any,
}

/**
 * iOS `actual` for [Biometric] using `LAContext` + Keychain Services.
 *
 * KEKs are stored directly in the shared Keychain Access Group (`kSecAttrAccessGroup`
 * when provisioned) with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` and
 * `kSecAccessControlBiometryCurrentSet`. Temporary KEK byte arrays are zeroized
 * immediately after crossing the callback boundary.
 */
@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
actual class Biometric actual constructor() {

    actual fun isAvailable(): Boolean {
        val ctx = LAContext()
        return ctx.canEvaluatePolicy(LAPolicyDeviceOwnerAuthenticationWithBiometrics, error = null)
    }

    actual fun isEnrolled(vaultKey: String): Boolean {
        if (!isAvailable()) return false
        val status = probeKekStatus(vaultKey)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    private fun probeKekStatus(vaultKey: String): Int {
        val account = accountForVault(vaultKey)
        // interactionNotAllowed prevents SecItemAuthDoQuery from blocking on coreauthd during scene-create.
        val probeCtx = LAContext().apply { interactionNotAllowed = true }
        return memScoped {
            val query = baseQuery(SERVICE_KEK, account) ?: return@memScoped -1
            val retainedCtx = CFBridgingRetain(probeCtx)
            try {
                CFDictionaryAddValue(query, kSecReturnAttributes, kCFBooleanTrue)
                CFDictionaryAddValue(query, kSecMatchLimit, kSecMatchLimitOne)
                CFDictionaryAddValue(query, kSecUseAuthenticationContext, retainedCtx)
                val result = alloc<CFTypeRefVar>()
                val status = SecItemCopyMatching(query, result.ptr)
                if (result.value != null) CFRelease(result.value)
                status
            } finally {
                if (retainedCtx != null) CFRelease(retainedCtx)
                CFRelease(query)
            }
        }
    }

    actual fun disenroll(vaultKey: String) {
        deleteItem(SERVICE_KEK, accountForVault(vaultKey))
    }

    actual fun enroll(
        vaultKey: String,
        kek: ByteArray,
        title: String,
        onSuccess: () -> Unit,
        onError: (code: Int, message: String) -> Unit,
    ) {
        val kekCopy = kek.copyOf()
        val ctx = LAContext()
        if (!ctx.canEvaluatePolicy(LAPolicyDeviceOwnerAuthenticationWithBiometrics, error = null)) {
            kekCopy.fill(0)
            lastEnrollStatus = "unavailable"
            onMain { onError(-1, "Biometric authentication is not available") }
            return
        }
        ctx.evaluatePolicy(
            LAPolicyDeviceOwnerAuthenticationWithBiometrics,
            localizedReason = title,
        ) { success, err ->
            if (!success) {
                kekCopy.fill(0)
                val code = mapLaErrorCode(err?.code)
                val msg = err?.localizedDescription ?: "Biometric authentication failed"
                lastEnrollStatus = "LAError ${err?.code}: $msg"
                onMain { onError(code, msg) }
                return@evaluatePolicy
            }
            val status = storeKekItem(
                account = accountForVault(vaultKey),
                kek = kekCopy,
                policy = BiometryPolicy.CurrentSet,
            )
            kekCopy.fill(0)
            if (status == errSecSuccess) {
                lastEnrollStatus = "ok (OSStatus 0)"
                onMain { onSuccess() }
            } else {
                lastEnrollStatus = "OSStatus $status"
                onMain { onError(status, "Keychain store failed (OSStatus $status)") }
            }
        }
    }

    actual fun unlock(
        vaultKey: String,
        title: String,
        onSuccess: (kek: ByteArray) -> Unit,
        onError: (code: Int, message: String) -> Unit,
    ) {
        val ctx = LAContext()
        if (!ctx.canEvaluatePolicy(LAPolicyDeviceOwnerAuthenticationWithBiometrics, error = null)) {
            lastUnlockStatus = "unavailable"
            onMain { onError(-1, "Biometric authentication is not available") }
            return
        }
        ctx.evaluatePolicy(
            LAPolicyDeviceOwnerAuthenticationWithBiometrics,
            localizedReason = title,
        ) { success, err ->
            if (!success) {
                val code = mapLaErrorCode(err?.code)
                val msg = err?.localizedDescription ?: "Biometric authentication failed"
                lastUnlockStatus = "LAError ${err?.code}: $msg"
                onMain { onError(code, msg) }
                return@evaluatePolicy
            }
            val account = accountForVault(vaultKey)
            val (status, bytes) = readKekItem(account, ctx)
            if (status == errSecSuccess && bytes != null) {
                lastUnlockStatus = "ok (OSStatus 0)"
                onMain {
                    val copy = bytes.copyOf()
                    bytes.fill(0)
                    onSuccess(copy)
                }
            } else {
                lastUnlockStatus = "OSStatus $status"
                val code = if (status == errSecUserCanceled) CODE_USER_CANCELED else status
                val msg = if (status == errSecItemNotFound) {
                    "Biometric key not found"
                } else {
                    "Keychain read failed (OSStatus $status)"
                }
                onMain { onError(code, msg) }
            }
        }
    }

    private fun storeKekItem(account: String, kek: ByteArray, policy: BiometryPolicy): Int {
        deleteItem(SERVICE_KEK, account)
        val flags = when (policy) {
            BiometryPolicy.CurrentSet -> kSecAccessControlBiometryCurrentSet
            BiometryPolicy.Any -> kSecAccessControlBiometryAny
        }
        val accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            flags,
            null,
        ) ?: return -1

        val data = kek.toMutableNSData()
        val retainedData = CFBridgingRetain(data)
        val query = baseQuery(SERVICE_KEK, account)
        return try {
            if (query == null || retainedData == null) return -1
            CFDictionaryAddValue(query, kSecAttrAccessControl, accessControl)
            CFDictionaryAddValue(query, kSecValueData, retainedData)
            SecItemAdd(query, null)
        } finally {
            data.zeroize()
            CFRelease(accessControl)
            if (retainedData != null) CFRelease(retainedData)
            if (query != null) CFRelease(query)
        }
    }

    private fun readKekItem(account: String, ctx: LAContext): Pair<Int, ByteArray?> {
        return memScoped {
            val query = baseQuery(SERVICE_KEK, account) ?: return@memScoped (-1 to null)
            val retainedCtx = CFBridgingRetain(ctx)
            val result = alloc<CFTypeRefVar>()
            try {
                CFDictionaryAddValue(query, kSecReturnData, kCFBooleanTrue)
                CFDictionaryAddValue(query, kSecMatchLimit, kSecMatchLimitOne)
                CFDictionaryAddValue(query, kSecUseAuthenticationContext, retainedCtx)
                val status = SecItemCopyMatching(query, result.ptr)
                if (status != errSecSuccess) return@memScoped (status to null)
                val data = CFBridgingRelease(result.value) as? NSData
                    ?: return@memScoped (-1 to null)
                status to data.toByteArray()
            } finally {
                if (retainedCtx != null) CFRelease(retainedCtx)
                CFRelease(query)
            }
        }
    }

    actual fun diagnostics(vaultKey: String): List<Pair<String, String>> {
        val ctx = LAContext()
        val available = ctx.canEvaluatePolicy(LAPolicyDeviceOwnerAuthenticationWithBiometrics, error = null)
        val biometryName = when (ctx.biometryType) {
            LABiometryTypeFaceID -> "FaceID"
            LABiometryTypeTouchID -> "TouchID"
            LABiometryTypeNone -> "None"
            else -> "Other(${ctx.biometryType})"
        }
        val probe = probeKekStatus(vaultKey)
        val enrolled = available && (probe == errSecSuccess || probe == errSecInteractionNotAllowed)
        val group = sharedKeychainAccessGroup() ?: "(default)"
        val activeVaultSet = sharedUserDefaults().stringForKey("activeVaultPath") != null
        return listOf(
            "Biometric available" to "$available ($biometryName)",
            "Biometric enrolled" to "$enrolled (probe OSStatus $probe)",
            "Keychain access group" to group,
            "Active vault pref" to if (activeVaultSet) "set" else "unset",
            "Last enroll" to (lastEnrollStatus ?: "none"),
            "Last unlock" to (lastUnlockStatus ?: "none"),
        )
    }

    private companion object {
        const val SERVICE_KEK = "app.baluard.mobile.kek"
        const val CODE_USER_CANCELED = 10

        @kotlin.concurrent.Volatile
        var lastEnrollStatus: String? = null

        @kotlin.concurrent.Volatile
        var lastUnlockStatus: String? = null

        fun mapLaErrorCode(laCode: Long?): Int = when (laCode) {
            LAErrorUserCancel, LAErrorAppCancel, LAErrorSystemCancel, LAErrorUserFallback ->
                CODE_USER_CANCELED
            null -> -1
            else -> laCode.toInt()
        }

        fun onMain(block: () -> Unit) {
            NSOperationQueue.mainQueue.addOperationWithBlock(block)
        }
    }
}

/**
 * Shared Keychain helper for non-biometric background-sync provider tokens
 * (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` in the shared access group).
 */
@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
internal object IosKeychainTokens {
    private const val SERVICE_PROVIDER = "app.baluard.mobile.provider"

    fun saveToken(account: String, secret: ByteArray): Boolean {
        deleteItem(SERVICE_PROVIDER, account)
        val data = secret.toNSData()
        val retainedData = CFBridgingRetain(data)
        val query = baseQuery(SERVICE_PROVIDER, account)
        return try {
            if (query == null || retainedData == null) return false
            CFDictionaryAddValue(
                query,
                kSecAttrAccessible,
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            )
            CFDictionaryAddValue(query, kSecValueData, retainedData)
            SecItemAdd(query, null) == errSecSuccess
        } finally {
            if (retainedData != null) CFRelease(retainedData)
            if (query != null) CFRelease(query)
        }
    }

    fun loadToken(account: String): ByteArray? = memScoped {
        val query = baseQuery(SERVICE_PROVIDER, account) ?: return@memScoped null
        val result = alloc<CFTypeRefVar>()
        try {
            CFDictionaryAddValue(query, kSecReturnData, kCFBooleanTrue)
            CFDictionaryAddValue(query, kSecMatchLimit, kSecMatchLimitOne)
            val status = SecItemCopyMatching(query, result.ptr)
            if (status != errSecSuccess) return@memScoped null
            val data = CFBridgingRelease(result.value) as? NSData ?: return@memScoped null
            data.toByteArray()
        } finally {
            CFRelease(query)
        }
    }

    fun deleteToken(account: String) {
        deleteItem(SERVICE_PROVIDER, account)
    }
}

@OptIn(ExperimentalForeignApi::class)
private fun baseQuery(service: String, account: String): CFMutableDictionaryRef? {
    val dict = CFDictionaryCreateMutable(
        kCFAllocatorDefault,
        0,
        kCFTypeDictionaryKeyCallBacks.ptr,
        kCFTypeDictionaryValueCallBacks.ptr,
    ) ?: return null
    val retainedService = CFBridgingRetain(service)
    val retainedAccount = CFBridgingRetain(account)
    val accessGroup = sharedKeychainAccessGroup()
    val retainedGroup = accessGroup?.let { CFBridgingRetain(it) }
    try {
        CFDictionaryAddValue(dict, kSecClass, kSecClassGenericPassword)
        if (retainedService != null) CFDictionaryAddValue(dict, kSecAttrService, retainedService)
        if (retainedAccount != null) CFDictionaryAddValue(dict, kSecAttrAccount, retainedAccount)
        if (retainedGroup != null) CFDictionaryAddValue(dict, kSecAttrAccessGroup, retainedGroup)
    } finally {
        if (retainedService != null) CFRelease(retainedService)
        if (retainedAccount != null) CFRelease(retainedAccount)
        if (retainedGroup != null) CFRelease(retainedGroup)
    }
    return dict
}

@OptIn(ExperimentalForeignApi::class)
private fun deleteItem(service: String, account: String) {
    val query = baseQuery(service, account) ?: return
    try {
        SecItemDelete(query)
    } finally {
        CFRelease(query)
    }
}

@OptIn(ExperimentalForeignApi::class)
private fun accountForVault(vaultKey: String): String {
    val bytes = vaultKey.encodeToByteArray()
    val digest = ByteArray(CC_SHA256_DIGEST_LENGTH)
    bytes.usePinned { inPinned ->
        digest.usePinned { outPinned ->
            CC_SHA256(
                inPinned.addressOf(0),
                bytes.size.toUInt(),
                outPinned.addressOf(0).reinterpret(),
            )
        }
    }
    return digest.joinToString("") { b ->
        val v = b.toInt() and 0xFF
        val hi = "0123456789abcdef"[v ushr 4]
        val lo = "0123456789abcdef"[v and 0x0F]
        "$hi$lo"
    }
}

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
private fun ByteArray.toNSData(): NSData {
    if (isEmpty()) return NSData()
    return usePinned { pinned ->
        NSData.create(bytes = pinned.addressOf(0), length = size.toULong())
    }
}

@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
private fun ByteArray.toMutableNSData(): platform.Foundation.NSMutableData {
    val mutable = platform.Foundation.NSMutableData.create(length = size.toULong())
        ?: return platform.Foundation.NSMutableData()
    if (isNotEmpty()) {
        val dst = mutable.mutableBytes
        if (dst != null) {
            usePinned { pinned ->
                memcpy(dst, pinned.addressOf(0), size.toULong())
            }
        }
    }
    return mutable
}

@OptIn(ExperimentalForeignApi::class)
private fun platform.Foundation.NSMutableData.zeroize() {
    val len = length
    val ptr = mutableBytes ?: return
    if (len > 0uL) {
        platform.posix.memset(ptr, 0, len)
    }
}

@OptIn(ExperimentalForeignApi::class)
private fun NSData.toByteArray(): ByteArray {
    val len = length.toInt()
    if (len == 0) return ByteArray(0)
    val out = ByteArray(len)
    val src: COpaquePointer = bytes ?: return ByteArray(0)
    out.usePinned { pinned ->
        memcpy(pinned.addressOf(0), src, length)
    }
    return out
}
