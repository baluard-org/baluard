package app.baluard.mobile.platform

import kotlin.concurrent.Volatile
import kotlinx.cinterop.ExperimentalForeignApi
import platform.Network.nw_path_is_constrained
import platform.Network.nw_path_is_expensive
import platform.Network.nw_path_monitor_create
import platform.Network.nw_path_monitor_set_queue
import platform.Network.nw_path_monitor_set_update_handler
import platform.Network.nw_path_monitor_start
import platform.darwin.dispatch_queue_create

/**
 * iOS `actual` for the Wi-Fi-only sync gate backed by `NWPathMonitor`.
 * Keeps a single started monitor updated on a dedicated serial queue so
 * [isMeteredNetwork] returns synchronously without blocking.
 */
@OptIn(ExperimentalForeignApi::class)
private object IosNetworkMonitor {
    @Volatile
    var metered: Boolean = false
        private set

    private val monitor = nw_path_monitor_create().also { m ->
        val queue = dispatch_queue_create("app.baluard.mobile.network", null)
        nw_path_monitor_set_update_handler(m) { path ->
            if (path != null) {
                metered = nw_path_is_expensive(path) || nw_path_is_constrained(path)
            }
        }
        nw_path_monitor_set_queue(m, queue)
        nw_path_monitor_start(m)
    }

    fun ensureStarted(): Boolean {
        monitor
        return metered
    }
}

actual fun isMeteredNetwork(): Boolean = IosNetworkMonitor.ensureStarted()
