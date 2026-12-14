package app.baluard.mobile.vault

// Pins the search-scope ruling: global (home) search never surfaces archived
// or trashed entries even on exact name hits, while the Archive screen's
// search runs over the archived slice alone. Desktop mirrors this by
// construction (selectSource feeds search per category).

import app.baluard.mobile.MobileCipherMeta
import app.baluard.mobile.data.VaultRepository
import app.baluard.mobile.sync.StubVault
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals

private fun meta(id: String, name: String, archived: Boolean = false) = MobileCipherMeta(
    id = id,
    name = name,
    cipherType = "login",
    favorite = false,
    username = null,
    tags = emptyList(),
    folderId = null,
    collectionId = null,
    archived = archived,
    expiresAt = null,
)

private class SeededVault(
    private val active: List<MobileCipherMeta>,
    private val archived: List<MobileCipherMeta>,
    private val trashed: List<MobileCipherMeta>,
) : StubVault() {
    override suspend fun listCiphers(): List<MobileCipherMeta> = active
    override suspend fun listArchivedCiphers(): List<MobileCipherMeta> = archived
    override suspend fun listTrashCiphers(): List<MobileCipherMeta> = trashed
}

class SearchScopeTest {
    // loadArchived/loadTrash seed the slices without touching android.util.Log
    // (refresh logs, and Log is not mocked in JVM unit tests).
    private suspend fun seededVm(
        active: List<MobileCipherMeta>,
        archived: List<MobileCipherMeta>,
        trashed: List<MobileCipherMeta>,
    ): Pair<VaultListViewModel, SeededVault> {
        val vm = VaultListViewModel(VaultRepository())
        val vault = SeededVault(active, archived, trashed)
        vm.loadArchived(vault)
        vm.loadTrash(vault)
        return vm to vault
    }

    @Test
    fun globalSearchNeverSurfacesArchivedOrTrashedEvenOnNameHits() = runTest {
        val (vm, _) = seededVm(
            active = listOf(meta("1", "Bank"), meta("2", "Bank Vault")),
            archived = listOf(meta("3", "Bank Archive", archived = true)),
            trashed = listOf(meta("4", "Bank Trash")),
        )
        vm.setQuery("Bank")
        val hits = vm.filtered(vm.ciphers.value)
        assertEquals(listOf("1", "2"), hits.map { it.id })
    }

    @Test
    fun archiveScreenSearchRunsOnlyOverTheArchivedSlice() = runTest {
        val (vm, _) = seededVm(
            active = listOf(meta("1", "Bank")),
            archived = listOf(meta("3", "Bank Archive", archived = true)),
            trashed = emptyList(),
        )
        vm.setQuery("Archive")

        // The Archive screen's base slice and visible list (VaultListScreen
        // filter shape: name, username, deep-content hit).
        val base = vm.listFor(EntryListKind.Archive)
        assertEquals(listOf("3"), base.map { it.id })
        val visible = base.filter {
            it.name.contains("Archive", ignoreCase = true) || vm.contentHit(it.id, "Archive")
        }
        assertEquals(listOf("3"), visible.map { it.id })

        // The same query over the global path surfaces nothing.
        assertEquals(emptyList(), vm.filtered(vm.ciphers.value))
    }
}
