package app.baluard.mobile.platform

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.Looper

private fun currentMetered(cm: ConnectivityManager): Boolean {
    val caps = cm.getNetworkCapabilities(cm.activeNetwork)
        ?: return cm.isActiveNetworkMetered
    return !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
}

/**
 * Metered-network check for the Wi-Fi-only sync gate. Runs on the calling
 * thread; ConnectivityManager active-network queries are cheap cached reads
 * (no blocking I/O).
 */
actual fun isMeteredNetwork(): Boolean {
    val cm = AppContextHolder.require()
        .getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        ?: return false // fail open: never block sync on a missing service
    return currentMetered(cm)
}

actual fun observeMeteredNetwork(onChange: (Boolean) -> Unit): NetworkMonitorSubscription {
    val context = AppContextHolder.require()
    val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        ?: return object : NetworkMonitorSubscription {
            override fun close() = Unit
        }
    val callback = object : ConnectivityManager.NetworkCallback() {
        private fun emit() = onChange(currentMetered(cm))
        override fun onAvailable(network: Network) = emit()
        override fun onLost(network: Network) = emit()
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = emit()
    }
    val handler = Handler(Looper.getMainLooper())
    cm.registerDefaultNetworkCallback(callback, handler)
    return object : NetworkMonitorSubscription {
        override fun close() {
            runCatching { cm.unregisterNetworkCallback(callback) }
        }
    }
}
