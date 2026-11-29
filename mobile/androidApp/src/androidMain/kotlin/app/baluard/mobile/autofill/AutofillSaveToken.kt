package app.baluard.mobile.autofill

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import app.baluard.mobile.platform.AppContextHolder
import app.baluard.mobile.platform.AutofillSavePrefill

/**
 * One-time token guarding the autofill save handoff (review finding #1:
 * getLaunchedFromPackage is API 34+, minSdk is 32). The :autofill service
 * mints a token into app-sandbox storage immediately before launching
 * MainActivity; the activity consumes it. Other apps can neither read the
 * sandbox file nor guess a UUID, and replay dies on first consume.
 */
object AutofillSaveToken {

    private const val FILE = "autofill_save_token"
    private const val KS_ALIAS = "baluard-autofill-save"
    private const val GCM_TAG_BITS = 128

    /** A save handoff is consumed at launch; anything older is stale. */
    private const val TTL_MS = 60_000L

    /**
     * Mint a token carrying the save payload. The captured credentials live
     * only in this Keystore-sealed sandbox file; the intent extra holds the
     * random token alone, so system_server and the task base intent never see them.
     */
    fun mint(username: String?, password: String?, uri: String?): String {
        val token = UUID.randomUUID().toString()
        runCatching {
            val dir = AppContextHolder.require().filesDir
            val payload = org.json.JSONObject().apply {
                put("token", token)
                put("created_at_ms", System.currentTimeMillis())
                put("username", username ?: "")
                put("password", password ?: "")
                put("uri", uri ?: "")
            }
            val sealed = sealPayload(payload.toString().toByteArray(Charsets.UTF_8))
            java.io.File(dir, FILE).writeText(Base64.encodeToString(sealed, Base64.NO_WRAP))
        }
        return token
    }

    /** Delete any leftover or expired handoff token on app startup. */
    fun sweepExpired() {
        val dir = AppContextHolder.get()?.filesDir ?: return
        val file = java.io.File(dir, FILE)
        if (!file.exists()) return
        val stored = runCatching { file.readText() }.getOrNull()
        val obj = stored?.let { decodePayload(it) }
        val age = obj?.let { System.currentTimeMillis() - it.optLong("created_at_ms", 0L) } ?: Long.MAX_VALUE
        if (age > TTL_MS) {
            runCatching { file.delete() }
        }
    }

    /**
     * Payload for [candidate], or null. Expired entries are swept on any read
     * regardless of token match; a valid non-expired entry is deleted only
     * when the token matches.
     */
    fun consume(candidate: String): AutofillSavePrefill? {
        val dir = AppContextHolder.get()?.filesDir ?: return null
        val file = java.io.File(dir, FILE)
        val stored = runCatching { file.readText() }.getOrNull()
        if (stored.isNullOrBlank()) return null
        val obj = decodePayload(stored) ?: run {
            runCatching { file.delete() }
            return null
        }
        val age = System.currentTimeMillis() - obj.optLong("created_at_ms", 0L)
        if (age > TTL_MS) {
            runCatching { file.delete() }
            return null
        }
        if (obj.optString("token") != candidate) return null
        runCatching { file.delete() }
        val username = obj.optString("username").ifBlank { null }
        val password = obj.optString("password").ifBlank { null }
        val uri = obj.optString("uri").ifBlank { null }
        if (username == null && password == null && uri == null) return null
        return AutofillSavePrefill(username, password, uri)
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(KS_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(
                KS_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey()
    }

    private fun sealPayload(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val ct = cipher.doFinal(plain)
        return byteArrayOf(iv.size.toByte()) + iv + ct
    }

    private fun decodePayload(stored: String): org.json.JSONObject? = runCatching {
        val blob = Base64.decode(stored, Base64.NO_WRAP)
        val ivLen = blob[0].toInt() and 0xFF
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ct = blob.copyOfRange(1 + ivLen, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        val plain = cipher.doFinal(ct)
        org.json.JSONObject(String(plain, Charsets.UTF_8))
    }.getOrNull()
}
