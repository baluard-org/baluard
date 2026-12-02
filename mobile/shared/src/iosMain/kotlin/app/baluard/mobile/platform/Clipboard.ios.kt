package app.baluard.mobile.platform

import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSData
import platform.Foundation.NSDate
import platform.Foundation.dateWithTimeIntervalSinceNow
import platform.UIKit.UIPasteboard
import platform.UIKit.UIPasteboardOptionExpirationDate
import platform.UIKit.UIPasteboardOptionLocalOnly
import platform.UniformTypeIdentifiers.UTTypeUTF8PlainText

/**
 * iOS `actual`: general pasteboard, marked local-only with `org.nspasteboard.ConcealedType`
 * and an OS-side expiration. `localOnly` keeps the secret off Universal Clipboard (it
 * would otherwise sync to the user's other Apple devices), `ConcealedType` signals
 * clipboard managers not to record history, and the expiration is enforced by iOS so
 * it fires even when the app process suspends in the background.
 */
@OptIn(ExperimentalForeignApi::class)
actual fun copyToClipboard(text: String): Boolean {
    val pb = UIPasteboard.generalPasteboard
    val seconds = ClipboardPrefs().loadSeconds()
    val utf8Type = UTTypeUTF8PlainText.identifier
    val item = mapOf(
        utf8Type to text,
        CONCEALED_TYPE to NSData(),
    )
    if (seconds <= 0) {
        // "Never" still must not leave the device.
        pb.setItems(
            listOf(item),
            options = mapOf(UIPasteboardOptionLocalOnly to true),
        )
        return true
    }
    pb.setItems(
        listOf(item),
        options = mapOf(
            UIPasteboardOptionLocalOnly to true,
            UIPasteboardOptionExpirationDate to NSDate.dateWithTimeIntervalSinceNow(seconds * 1.0),
        ),
    )
    return true
}

private const val CONCEALED_TYPE = "org.nspasteboard.ConcealedType"
