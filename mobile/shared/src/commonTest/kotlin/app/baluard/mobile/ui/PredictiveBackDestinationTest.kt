package app.baluard.mobile.ui

import app.baluard.mobile.MobileRepo
import app.baluard.mobile.onboarding.ProviderFlowViewModel
import app.baluard.mobile.vault.EntryListKind
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The predictive back preview shows the destination screen while the user
 * gestures, so destination computation must exactly mirror the commit
 * handler's when-chain. Fail-first: the function did not exist before the
 * predictive back feature.
 */
class PredictiveBackDestinationTest {

    @Test
    fun `detail, edit, and notes return to the expected destination`() {
        assertEquals(Nav.List, predictiveBackDestination(Nav.Detail("c1"), origin = null))
        assertEquals(Nav.EntryList(EntryListKind.Favorites), predictiveBackDestination(Nav.Detail("c1"), origin = Nav.EntryList(EntryListKind.Favorites)))
        assertEquals(Nav.List, predictiveBackDestination(Nav.Edit("c1"), origin = null))
        assertEquals(Nav.Detail("c1"), predictiveBackDestination(Nav.Edit("c1"), origin = Nav.Detail("c1")))
        assertEquals(Nav.Detail("c1"), predictiveBackDestination(Nav.Notes("c1"), origin = null))
    }

    @Test
    fun `same-depth gesture back selects pop instead of push`() {
        val origin = Nav.EntryList(EntryListKind.Favorites)
        val detail = Nav.Detail("c1")

        val androidCommitting = NavGestureState.Committing(
            from = detail,
            destination = origin,
            fromLeftEdge = true,
            viaIosSwipe = false,
        )
        assertEquals(
            NavTransitionKind.AndroidPredictivePop,
            resolveNavTransitionKind(androidCommitting, initialState = detail, forward = true),
        )

        val iosCommitting = androidCommitting.copy(viaIosSwipe = true)
        assertEquals(
            NavTransitionKind.IosSwipePop,
            resolveNavTransitionKind(iosCommitting, initialState = detail, forward = true),
        )

        assertEquals(
            NavTransitionKind.Push,
            resolveNavTransitionKind(NavGestureState.Idle, initialState = detail, forward = true),
        )
        assertEquals(
            NavTransitionKind.Pop,
            resolveNavTransitionKind(NavGestureState.Idle, initialState = detail, forward = false),
        )
    }

    @Test
    fun `settings sub-pages return to settings`() {
        assertEquals(Nav.Settings, predictiveBackDestination(Nav.People, origin = null))
        assertEquals(Nav.Settings, predictiveBackDestination(Nav.Diagnostics, origin = null))
        assertEquals(Nav.Settings, predictiveBackDestination(Nav.GitBackup, origin = null))
    }

    @Test
    fun `level-one screens return to the list`() {
        assertEquals(Nav.List, predictiveBackDestination(Nav.Generator, origin = null))
        assertEquals(Nav.List, predictiveBackDestination(Nav.Settings, origin = null))
        assertEquals(Nav.List, predictiveBackDestination(Nav.CategoryList, origin = null))
        assertEquals(Nav.List, predictiveBackDestination(Nav.EntryList(EntryListKind.Favorites), origin = null))
    }

    @Test
    fun `the list is the root and never previews`() {
        assertNull(predictiveBackDestination(Nav.List, origin = null))
    }

    @Test
    fun `provider stages return to pick provider or repos unless busy`() {
        val repos = listOf(
            MobileRepo(
                name = "vault",
                fullName = "org/vault",
                cloneUrl = "https://example.com/org/vault.git",
                private = true,
                vaultSlug = "vault",
                vaultId = "v1",
            ),
        )

        assertNull(providerStageBackDestination(ProviderFlowViewModel.Stage.PickProvider, busy = false, repos = repos))
        assertNull(providerStageBackDestination(ProviderFlowViewModel.Stage.Cloning, busy = false, repos = repos))
        assertNull(providerStageBackDestination(ProviderFlowViewModel.Stage.Enroll, busy = true, repos = repos))

        assertEquals(
            ProviderFlowViewModel.Stage.PickProvider,
            providerStageBackDestination(ProviderFlowViewModel.Stage.WebAuth, busy = false, repos = repos),
        )
        assertEquals(
            ProviderFlowViewModel.Stage.PickProvider,
            providerStageBackDestination(ProviderFlowViewModel.Stage.Repos(repos), busy = false, repos = repos),
        )
        assertEquals(
            ProviderFlowViewModel.Stage.Repos(repos),
            providerStageBackDestination(ProviderFlowViewModel.Stage.Enroll, busy = false, repos = repos),
        )
        assertEquals(
            ProviderFlowViewModel.Stage.PickProvider,
            providerStageBackDestination(ProviderFlowViewModel.Stage.Enroll, busy = false, repos = emptyList()),
        )
        assertTrue(providerStageDepth(ProviderFlowViewModel.Stage.Enroll) > providerStageDepth(ProviderFlowViewModel.Stage.Repos(repos)))
    }
}
