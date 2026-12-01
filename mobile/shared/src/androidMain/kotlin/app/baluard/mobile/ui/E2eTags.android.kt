package app.baluard.mobile.ui

import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId

@OptIn(androidx.compose.ui.ExperimentalComposeUiApi::class)
actual fun Modifier.e2eTestTagsAsResourceId(): Modifier =
    semantics { testTagsAsResourceId = true }
