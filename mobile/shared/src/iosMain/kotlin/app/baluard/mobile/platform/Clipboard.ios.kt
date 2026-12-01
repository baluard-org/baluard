package app.baluard.mobile.platform

import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSDate
import platform.Foundation.dateWithTimeIntervalSinceNow
import platform.UIKit.UIPasteboard
import platform.UIKit.UIPasteboardOptionExpirationDate
import platform.UIKit.UIPasteboardOptionLocalOnly
import platform.UniformTypeIdentifiers.UTTypeUTF8PlainText

/**
 * iOS `actual`: general pasteboard, marked local-only with an OS-side
 * expiration. `localOnly` keeps the secret off Universal Clipboard (it
 * would otherwise sync to the user's other Apple devices), and the
 * expiration is enforced by iOS, so it fires even though the app process
 * suspends in the background — a `delay`-based clear would never run.
 */
@OptIn(ExperimentalForeignApi::class)
actual fun copyToClipboard(text: String): Boolean {
    val pb = UIPasteboard.generalPasteboard
    val seconds = ClipboardPrefs().loadSeconds()
    val utf8Type = UTTypeUTF8PlainText.identifier
    if (seconds <= 0) {
        // "Never" still must not leave the device.
        pb.setItems(
            listOf(mapOf(utf8Type to text)),
            options = mapOf(UIPasteboardOptionLocalOnly to true),
        )
        return true
    }
    pb.setItems(
        listOf(mapOf(utf8Type to text)),
        options = mapOf(
            UIPasteboardOptionLocalOnly to true,
            UIPasteboardOptionExpirationDate to NSDate.dateWithTimeIntervalSinceNow(seconds * 1.0),
        ),
    )
    return true
}
