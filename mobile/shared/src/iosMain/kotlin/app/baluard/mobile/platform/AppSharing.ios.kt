package app.baluard.mobile.platform

import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSBundle
import platform.Foundation.NSFileManager
import platform.Foundation.NSFileProtectionCompleteUntilFirstUserAuthentication
import platform.Foundation.NSFileProtectionKey
import platform.Foundation.NSUserDefaults
import platform.UIKit.UIApplication
import platform.UIKit.UIViewController
import platform.UIKit.UIWindow
import platform.UIKit.UIWindowScene

internal const val APP_GROUP_ID = "group.app.baluard.mobile"

internal fun sharedUserDefaults(): NSUserDefaults =
    NSUserDefaults(suiteName = APP_GROUP_ID) ?: NSUserDefaults.standardUserDefaults

/**
 * Keychain Access Group from Info.plist (`$(AppIdentifierPrefix)app.baluard.shared`),
 * or null on unprovisioned local/simulator builds so Keychain falls back to the
 * app's default access group.
 */
internal fun sharedKeychainAccessGroup(): String? =
    (NSBundle.mainBundle.objectForInfoDictionaryKey("BaluardKeychainAccessGroup") as? String)
        ?.trim()
        ?.takeIf { it.isNotEmpty() }

@OptIn(ExperimentalForeignApi::class)
internal fun applyUntilFirstUnlockProtection(path: String) {
    NSFileManager.defaultManager.setAttributes(
        mapOf(NSFileProtectionKey to NSFileProtectionCompleteUntilFirstUserAuthentication),
        ofItemAtPath = path,
        error = null,
    )
}

internal fun topViewController(): UIViewController? {
    val scenes = UIApplication.sharedApplication.connectedScenes
    val window = scenes
        .filterIsInstance<UIWindowScene>()
        .flatMap { it.windows.filterIsInstance<UIWindow>() }
        .firstOrNull { it.isKeyWindow() }
        ?: UIApplication.sharedApplication.keyWindow
    var vc = window?.rootViewController ?: return null
    while (true) {
        val presented = vc.presentedViewController ?: break
        vc = presented
    }
    return vc
}
