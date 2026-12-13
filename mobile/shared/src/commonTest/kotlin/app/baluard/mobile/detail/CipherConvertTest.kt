package app.baluard.mobile.detail

import app.baluard.mobile.data.VaultRepository
import app.baluard.mobile.sync.StubVault
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * ADR 0125: the convert call must ride the daemon-wire payload shape
 * ({"id","target"} camelCase) and count the labels-only moves for the toast;
 * route refusals surface as the plain-language error, never as a message.
 */
class CipherConvertTest {

    @Test
    fun convertSendsDaemonWirePayloadAndCountsMoves() = runTest {
        val vault = StubVault()
        vault.convertReport =
            """{"id":"c1","target":"secureNote","moves":[
                {"label":"Password","to":"hidden_field"},
                {"label":"TOTP seed","to":"hidden_field"},
                {"label":"URI","to":"notes"}]}"""
        val vm = CipherDetailViewModel(VaultRepository())
        vm.convert(vault, "c1", "secureNote")
        assertEquals("""{"id":"c1","target":"secureNote"}""", vault.lastConvertPayload)
        assertEquals("Converted. 3 fields moved.", vm.convertMessage)
        vm.ackConvertMessage()
        assertNull(vm.convertMessage)
    }

    @Test
    fun convertSurfacesRouteRefusalsAsErrors() = runTest {
        val vault = StubVault()
        val vm = CipherDetailViewModel(VaultRepository())
        vm.convert(vault, "c1", "sshKey")
        assertTrue(
            vm.error?.contains("cannot convert into SSH key") == true,
            "refusal surfaced: ${vm.error}",
        )
        assertNull(vm.convertMessage)
        assertEquals("""{"id":"c1","target":"sshKey"}""", vault.lastConvertPayload)
    }
}
