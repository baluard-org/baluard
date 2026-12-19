package app.baluard.mobile.passkeys

import java.io.IOException
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory

/** Fetches https://<rpId>/.well-known/assetlinks.json (injectable for tests). */
interface AssetLinkFetcher {
    /** Returns the body, or throws on any failure (every failure is a refusal). */
    fun fetchAssetLinks(relyingPartyId: String): String
}

/** Hardened DAL fetch: HTTPS only, no redirects, 5s timeout, 64 KiB cap (§7). */
class HttpAssetLinkFetcher : AssetLinkFetcher {
    override fun fetchAssetLinks(relyingPartyId: String): String {
        // String checks on the name are not enough (DNS rebinding, integer
        // IPs): resolve once and refuse any non-public address.
        val addrs = InetAddress.getAllByName(relyingPartyId)
        if (addrs.isEmpty() || addrs.any { !isPublicAddress(it) }) {
            throw IOException("assetlinks host is not a public address")
        }
        val url = URL("https://$relyingPartyId/.well-known/assetlinks.json")
        val conn = url.openConnection() as HttpURLConnection
        if (conn is HttpsURLConnection) {
            conn.sslSocketFactory = PinnedAddressSslSocketFactory(
                HttpsURLConnection.getDefaultSSLSocketFactory(),
                addrs,
            )
        }
        return try {
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 5_000
            conn.readTimeout = 5_000
            conn.requestMethod = "GET"
            val code = conn.responseCode
            if (code != 200) throw IOException("assetlinks HTTP $code")
            val body = conn.inputStream.use { input ->
                val buf = ByteArray(MAX_BODY_BYTES + 1)
                var read = 0
                while (read <= MAX_BODY_BYTES) {
                    val n = input.read(buf, read, buf.size - read)
                    if (n < 0) break
                    read += n
                }
                if (read > MAX_BODY_BYTES) throw IOException("assetlinks over 64 KiB")
                String(buf, 0, read, Charsets.UTF_8)
            }
            body
        } finally {
            conn.disconnect()
        }
    }

    private class PinnedAddressSslSocketFactory(
        private val delegate: SSLSocketFactory,
        private val vettedAddrs: Array<InetAddress>,
    ) : SSLSocketFactory() {
        override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
        override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

        override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket {
            // Re-check the connected peer before TLS ClientHello so DNS
            // rebinding between pre-flight and connect cannot reach an internal IP.
            if (!isPublicAddress(s.inetAddress)) {
                runCatching { s.close() }
                throw IOException("assetlinks host rebound to non-public address")
            }
            return delegate.createSocket(s, host, port, autoClose)
        }

        override fun createSocket(host: String, port: Int): Socket =
            connectPinned(host, port, null, 0)

        override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
            connectPinned(host, port, localHost, localPort)

        override fun createSocket(host: InetAddress, port: Int): Socket {
            if (!isPublicAddress(host)) throw IOException("assetlinks host is not a public address")
            return delegate.createSocket(host, port)
        }

        override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket {
            if (!isPublicAddress(address)) throw IOException("assetlinks host is not a public address")
            return delegate.createSocket(address, port, localAddress, localPort)
        }

        private fun connectPinned(host: String, port: Int, localHost: InetAddress?, localPort: Int): Socket {
            var lastErr: IOException? = null
            for (addr in vettedAddrs) {
                if (!isPublicAddress(addr)) continue
                val raw = Socket()
                try {
                    if (localHost != null) raw.bind(InetSocketAddress(localHost, localPort))
                    raw.connect(InetSocketAddress(addr, port), CONNECT_TIMEOUT_MS)
                    return delegate.createSocket(raw, host, port, true)
                } catch (e: IOException) {
                    lastErr = e
                    runCatching { raw.close() }
                }
            }
            throw lastErr ?: IOException("assetlinks connect failed")
        }
    }

    private companion object {
        const val MAX_BODY_BYTES = 64 * 1024
        const val CONNECT_TIMEOUT_MS = 5_000

        fun isPublicAddress(addr: InetAddress?): Boolean {
            if (addr == null) return false
            val b = addr.address
            val isCgnat = b.size == 4 && (b[0].toInt() and 0xFF) == 100 && (b[1].toInt() and 0xC0) == 64
            val isUla = b.size == 16 && (b[0].toInt() and 0xFE) == 0xFC
            return !(addr.isLoopbackAddress || addr.isLinkLocalAddress ||
                addr.isSiteLocalAddress || addr.isAnyLocalAddress || addr.isMulticastAddress ||
                isCgnat || isUla)
        }
    }
}
