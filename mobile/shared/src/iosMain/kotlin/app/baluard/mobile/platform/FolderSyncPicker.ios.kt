package app.baluard.mobile.platform

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import kotlinx.cinterop.ExperimentalForeignApi
import platform.Foundation.NSData
import platform.Foundation.NSFileCoordinator
import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSURL
import platform.Foundation.dataWithContentsOfURL
import platform.Foundation.writeToURL
import platform.UIKit.UIDocumentPickerDelegateProtocol
import platform.UIKit.UIDocumentPickerViewController
import platform.UniformTypeIdentifiers.UTTypeFolder
import platform.darwin.NSObject

private const val BOOKMARK_KEY = "baluard_folder_sync_bookmark"

@OptIn(ExperimentalForeignApi::class)
@Composable
actual fun rememberFolderSyncBridge(): FolderSyncBridge = remember {
    var activeDelegate: NSObject? = null
    object : FolderSyncBridge {
        override fun pickAndMirrorFolder(onMirrorReady: (String?) -> Unit) {
            val vc = topViewController()
            if (vc == null) {
                val existing = restoreBookmark()
                if (existing == null) {
                    onMirrorReady(null)
                    return
                }
                val mirror = iosMirrorRoot()
                coordinateFolder(existing, writing = false) { scoped ->
                    copyUrlTreeToLocal(scoped, mirror)
                }
                onMirrorReady(mirror)
                return
            }

            val picker = UIDocumentPickerViewController(
                forOpeningContentTypes = listOf(UTTypeFolder),
                asCopy = false,
            )
            val delegate = object : NSObject(), UIDocumentPickerDelegateProtocol {
                override fun documentPicker(
                    controller: UIDocumentPickerViewController,
                    didPickDocumentsAtURLs: List<*>,
                ) {
                    activeDelegate = null
                    val url = didPickDocumentsAtURLs.firstOrNull() as? NSURL
                    if (url == null) {
                        onMirrorReady(null)
                        return
                    }
                    saveBookmark(url)
                    val mirror = iosMirrorRoot()
                    coordinateFolder(url, writing = false) { scoped ->
                        copyUrlTreeToLocal(scoped, mirror)
                    }
                    onMirrorReady(mirror)
                }

                override fun documentPickerWasCancelled(controller: UIDocumentPickerViewController) {
                    activeDelegate = null
                    onMirrorReady(null)
                }
            }
            activeDelegate = delegate
            picker.delegate = delegate
            picker.allowsMultipleSelection = false
            vc.presentViewController(picker, animated = true, completion = null)
        }

        override fun pushMirrorToRemote(mirrorPath: String) {
            val url = restoreBookmark() ?: return
            coordinateFolder(url, writing = true) { scoped ->
                copyLocalToUrlTree(mirrorPath, scoped)
            }
        }

        override fun pullRemoteToMirror(mirrorPath: String) {
            val url = restoreBookmark() ?: return
            coordinateFolder(url, writing = false) { scoped ->
                copyUrlTreeToLocal(scoped, mirrorPath)
            }
        }
    }
}

@OptIn(ExperimentalForeignApi::class)
private fun saveBookmark(url: NSURL) {
    val accessed = url.startAccessingSecurityScopedResource()
    try {
        val data = url.bookmarkDataWithOptions(
            options = 0uL,
            includingResourceValuesForKeys = null,
            relativeToURL = null,
            error = null,
        ) ?: return
        sharedUserDefaults().setObject(data, forKey = BOOKMARK_KEY)
    } finally {
        if (accessed) url.stopAccessingSecurityScopedResource()
    }
}

@OptIn(ExperimentalForeignApi::class)
private fun restoreBookmark(): NSURL? {
    val data = sharedUserDefaults().dataForKey(BOOKMARK_KEY) ?: return null
    return NSURL.URLByResolvingBookmarkData(
        data,
        options = 0uL,
        relativeToURL = null,
        bookmarkDataIsStale = null,
        error = null,
    )
}

@OptIn(ExperimentalForeignApi::class)
private fun iosMirrorRoot(): String {
    val fm = NSFileManager.defaultManager
    val base = NSTemporaryDirectory().trimEnd('/')
    val dir = "$base/baluard_folder_sync_mirror"
    fm.createDirectoryAtPath(dir, withIntermediateDirectories = true, attributes = null, error = null)
    return dir
}

@OptIn(ExperimentalForeignApi::class)
private fun coordinateFolder(url: NSURL, writing: Boolean, block: (NSURL) -> Unit) {
    if (!url.startAccessingSecurityScopedResource()) return
    try {
        val coordinator = NSFileCoordinator(filePresenter = null)
        if (writing) {
            coordinator.coordinateWritingItemAtURL(url, options = 0uL, error = null) { target ->
                if (target != null) block(target)
            }
        } else {
            coordinator.coordinateReadingItemAtURL(url, options = 0uL, error = null) { target ->
                if (target != null) block(target)
            }
        }
    } finally {
        url.stopAccessingSecurityScopedResource()
    }
}

@OptIn(ExperimentalForeignApi::class)
private fun copyUrlTreeToLocal(srcUrl: NSURL, dstDir: String) {
    val fm = NSFileManager.defaultManager
    val srcPath = srcUrl.path ?: return
    val items = fm.subpathsOfDirectoryAtPath(srcPath, error = null) ?: return
    for (relAny in items) {
        val rel = relAny as? String ?: continue
        val srcFile = "$srcPath/$rel"
        val dstFile = "$dstDir/$rel"
        val parent = dstFile.substringBeforeLast('/')
        fm.createDirectoryAtPath(parent, withIntermediateDirectories = true, attributes = null, error = null)
        val data = NSData.dataWithContentsOfURL(NSURL.fileURLWithPath(srcFile)) ?: continue
        data.writeToURL(NSURL.fileURLWithPath(dstFile), atomically = true)
    }
}

@OptIn(ExperimentalForeignApi::class)
private fun copyLocalToUrlTree(srcDir: String, dstUrl: NSURL) {
    val fm = NSFileManager.defaultManager
    val dstPath = dstUrl.path ?: return
    val items = fm.subpathsOfDirectoryAtPath(srcDir, error = null) ?: return
    for (relAny in items) {
        val rel = relAny as? String ?: continue
        val srcFile = "$srcDir/$rel"
        val dstFile = "$dstPath/$rel"
        val parent = dstFile.substringBeforeLast('/')
        fm.createDirectoryAtPath(parent, withIntermediateDirectories = true, attributes = null, error = null)
        val data = NSData.dataWithContentsOfURL(NSURL.fileURLWithPath(srcFile)) ?: continue
        data.writeToURL(NSURL.fileURLWithPath(dstFile), atomically = true)
    }
}
