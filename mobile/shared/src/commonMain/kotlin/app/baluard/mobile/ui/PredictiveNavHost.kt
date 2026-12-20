package app.baluard.mobile.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedContentTransitionScope
import androidx.compose.animation.ContentTransform
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.FastOutLinearInEasing
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.awaitHorizontalTouchSlopOrCancellation
import androidx.compose.foundation.gestures.horizontalDrag
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.input.pointer.positionChange
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private val StandardDecelerateEasing = CubicBezierEasing(0f, 0f, 0f, 1f)

/** Explicit FSM for in-flight predictive back / iOS swipe-back gestures. */
internal sealed interface NavGestureState<out T> {
    data object Idle : NavGestureState<Nothing>
    data class Dragging<T>(
        val from: T,
        val destination: T,
        val fromLeftEdge: Boolean,
    ) : NavGestureState<T>
    data class Committing<T>(
        val from: T,
        val destination: T,
        val fromLeftEdge: Boolean,
        val viaIosSwipe: Boolean,
    ) : NavGestureState<T>
}

internal enum class NavTransitionKind {
    IosSwipePop,
    AndroidPredictivePop,
    Push,
    Pop,
}

/**
 * Chooses the transition from active gesture state first so same-depth back
 * navigation (e.g. Detail -> EntryList) never plays a forward push animation.
 */
internal fun <T> resolveNavTransitionKind(
    gestureState: NavGestureState<T>,
    initialState: T,
    forward: Boolean,
): NavTransitionKind = when {
    gestureState is NavGestureState.Committing && gestureState.from == initialState -> {
        if (gestureState.viaIosSwipe) NavTransitionKind.IosSwipePop else NavTransitionKind.AndroidPredictivePop
    }
    gestureState is NavGestureState.Dragging && gestureState.from == initialState && !forward -> {
        NavTransitionKind.AndroidPredictivePop
    }
    forward -> NavTransitionKind.Push
    else -> NavTransitionKind.Pop
}

/** Standard non-gesture push/pop transition tailored to the host OS. */
internal fun platformPushPopTransition(forward: Boolean): ContentTransform =
    if (isIosPlatform) {
        if (forward) {
            slideInHorizontally(tween(300, easing = FastOutSlowInEasing)) { it }
                .togetherWith(
                    slideOutHorizontally(tween(300, easing = FastOutSlowInEasing)) { -(it * 0.30f).toInt() },
                )
        } else {
            slideInHorizontally(tween(300, easing = FastOutSlowInEasing)) { -(it * 0.30f).toInt() }
                .togetherWith(
                    slideOutHorizontally(tween(300, easing = FastOutSlowInEasing)) { it },
                )
        }
    } else if (forward) {
        (slideInHorizontally(tween(240, easing = FastOutSlowInEasing)) { (it * 0.14f).toInt() } +
            fadeIn(tween(240, easing = FastOutSlowInEasing)))
            .togetherWith(
                slideOutHorizontally(tween(200, easing = FastOutLinearInEasing)) { -(it * 0.06f).toInt() } +
                    fadeOut(tween(200, easing = FastOutLinearInEasing)),
            )
    } else {
        (slideInHorizontally(tween(240, easing = FastOutSlowInEasing)) { -(it * 0.12f).toInt() } +
            fadeIn(tween(240, easing = FastOutSlowInEasing)))
            .togetherWith(
                slideOutHorizontally(tween(200, easing = FastOutLinearInEasing)) { (it * 0.22f).toInt() } +
                    fadeOut(tween(200, easing = FastOutLinearInEasing)),
            )
    }

/**
 * Shared navigation host with OS-native back transitions:
 * - Android: predictive back gesture scales, rounds, and shifts the active
 *   screen right over a dimmed destination preview, then slides off-screen to
 *   the right on commit.
 * - iOS: UIKit-style horizontal push/pop with parallax plus an interactive
 *   left-edge swipe-back gesture.
 */
@Composable
internal fun <T> PredictiveNavHost(
    targetState: T,
    depth: (T) -> Int,
    backDestination: (T) -> T?,
    onBack: () -> Unit,
    label: String,
    resetKey: Any? = Unit,
    enabled: Boolean = true,
    customTransition: (AnimatedContentTransitionScope<T>.() -> ContentTransform?)? = null,
    modifier: Modifier = Modifier,
    content: @Composable (T) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var gestureState by remember { mutableStateOf<NavGestureState<T>>(NavGestureState.Idle) }
    val predictiveProgress = remember { Animatable(0f) }
    var activeDragProgress by remember { mutableFloatStateOf(0f) }
    var isActivelyDragging by remember { mutableStateOf(false) }
    var containerWidthPx by remember { mutableFloatStateOf(0f) }

    fun currentProgress(): Float =
        (if (isActivelyDragging) activeDragProgress else predictiveProgress.value).coerceIn(0f, 1f)

    LaunchedEffect(resetKey) {
        gestureState = NavGestureState.Idle
        isActivelyDragging = false
        activeDragProgress = 0f
        predictiveProgress.snapTo(0f)
    }

    // Hold the commit transform until targetState actually changes (supporting
    // async onBack flows like auth.switchTo) and the exit animation finishes,
    // with a safety timeout if onBack turns out to be a no-op.
    LaunchedEffect(gestureState, targetState) {
        val committing = gestureState as? NavGestureState.Committing ?: return@LaunchedEffect
        if (targetState == committing.from) {
            delay(1000)
        } else {
            delay(if (committing.viaIosSwipe) 50L else 240L)
        }
        gestureState = NavGestureState.Idle
        isActivelyDragging = false
        activeDragProgress = 0f
        predictiveProgress.snapTo(0f)
    }

    val currentDestination = backDestination(targetState)
    val canSwipeBack = enabled && currentDestination != null

    if (!isIosPlatform) {
        PredictiveBackHandler(
            enabled = canSwipeBack,
            onProgress = { event ->
                val dest = backDestination(targetState) ?: return@PredictiveBackHandler
                val current = gestureState
                if (current !is NavGestureState.Dragging || current.from != targetState) {
                    gestureState = NavGestureState.Dragging(targetState, dest, event.fromLeftEdge)
                }
                isActivelyDragging = true
                activeDragProgress = event.progress
            },
            onCancelled = {
                val p = currentProgress()
                isActivelyDragging = false
                scope.launch {
                    predictiveProgress.snapTo(p)
                    predictiveProgress.animateTo(0f, tween(140, easing = FastOutSlowInEasing))
                    // Skipped automatically if a new gesture cancels this coroutine.
                    gestureState = NavGestureState.Idle
                    activeDragProgress = 0f
                }
            },
            onBack = {
                val dragging = gestureState as? NavGestureState.Dragging
                if (dragging != null && dragging.from == targetState) {
                    val p = currentProgress()
                    // Keep activeDragProgress until snapTo finishes so the exiting
                    // card does not flash back to full scale for one frame.
                    scope.launch {
                        predictiveProgress.snapTo(p)
                        isActivelyDragging = false
                    }
                    gestureState = NavGestureState.Committing(
                        from = dragging.from,
                        destination = dragging.destination,
                        fromLeftEdge = dragging.fromLeftEdge,
                        viaIosSwipe = false,
                    )
                }
                onBack()
            },
        )
    }

    val iosSwipeModifier = if (isIosPlatform && canSwipeBack) {
        Modifier.pointerInput(targetState, canSwipeBack, containerWidthPx) {
            val edgePx = 24.dp.toPx()
            awaitEachGesture {
                val down = awaitFirstDown(requireUnconsumed = false)
                if (down.position.x > edgePx) return@awaitEachGesture
                val dest = backDestination(targetState) ?: return@awaitEachGesture
                var started = false
                var totalDrag = 0f
                val dragResult = awaitHorizontalTouchSlopOrCancellation(down.id) { change, over ->
                    if (over > 0f) {
                        started = true
                        totalDrag = over
                        change.consume()
                        gestureState = NavGestureState.Dragging(targetState, dest, fromLeftEdge = true)
                        val w = containerWidthPx.coerceAtLeast(1f)
                        isActivelyDragging = true
                        activeDragProgress = (totalDrag / w).coerceIn(0f, 1f)
                    }
                }
                if (dragResult == null || !started) {
                    if (started) {
                        isActivelyDragging = false
                        activeDragProgress = 0f
                        gestureState = NavGestureState.Idle
                        scope.launch { predictiveProgress.snapTo(0f) }
                    }
                    return@awaitEachGesture
                }
                val completed = horizontalDrag(dragResult.id) { change ->
                    totalDrag = (totalDrag + change.positionChange().x).coerceAtLeast(0f)
                    change.consume()
                    val w = containerWidthPx.coerceAtLeast(1f)
                    isActivelyDragging = true
                    activeDragProgress = (totalDrag / w).coerceIn(0f, 1f)
                }
                val finalProgress = (totalDrag / containerWidthPx.coerceAtLeast(1f)).coerceIn(0f, 1f)
                isActivelyDragging = false
                if (completed && finalProgress > 0.35f) {
                    scope.launch {
                        predictiveProgress.snapTo(finalProgress)
                        predictiveProgress.animateTo(1f, tween(180, easing = FastOutSlowInEasing))
                        gestureState = NavGestureState.Committing(
                            from = targetState,
                            destination = dest,
                            fromLeftEdge = true,
                            viaIosSwipe = true,
                        )
                        onBack()
                    }
                } else {
                    scope.launch {
                        predictiveProgress.snapTo(finalProgress)
                        predictiveProgress.animateTo(0f, tween(180, easing = FastOutSlowInEasing))
                        activeDragProgress = 0f
                        gestureState = NavGestureState.Idle
                    }
                }
            }
        }
    } else {
        Modifier
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .onSizeChanged { containerWidthPx = it.width.toFloat() }
            .then(iosSwipeModifier),
    ) {
        val dragging = gestureState as? NavGestureState.Dragging
        if (dragging != null) {
            Box(
                Modifier
                    .fillMaxSize()
                    .graphicsLayer {
                        val prog = currentProgress()
                        if (isIosPlatform && containerWidthPx > 0f) {
                            translationX = -containerWidthPx * 0.30f * (1f - prog)
                        }
                    }
                    .drawWithContent {
                        drawContent()
                        val prog = currentProgress()
                        val scrimAlpha = if (isIosPlatform) 0.15f * (1f - prog) else 0.22f * (1f - prog)
                        if (scrimAlpha > 0f) {
                            drawRect(Color.Black.copy(alpha = scrimAlpha))
                        }
                    },
            ) {
                content(dragging.destination)
            }
        }

        AnimatedContent(
            targetState = targetState,
            transitionSpec = {
                val forward = depth(targetState) >= depth(initialState)
                when (resolveNavTransitionKind(gestureState, initialState, forward)) {
                    NavTransitionKind.IosSwipePop -> EnterTransition.None togetherWith ExitTransition.None
                    NavTransitionKind.AndroidPredictivePop -> {
                        // Draw destination behind the exiting card; default zIndex 0f
                        // places the opaque EnterTransition.None on top and hides the exit.
                        ContentTransform(
                            targetContentEnter = EnterTransition.None,
                            initialContentExit = slideOutHorizontally(tween(220, easing = FastOutSlowInEasing)) { it } +
                                fadeOut(tween(220, easing = FastOutLinearInEasing)),
                            targetContentZIndex = -1f,
                        )
                    }
                    NavTransitionKind.Push, NavTransitionKind.Pop -> {
                        customTransition?.invoke(this) ?: platformPushPopTransition(forward)
                    }
                }
            },
            label = label,
            modifier = Modifier.fillMaxSize(),
        ) { state ->
            val activeFrom = when (val gs = gestureState) {
                is NavGestureState.Dragging -> gs.from to gs.fromLeftEdge
                is NavGestureState.Committing -> gs.from to gs.fromLeftEdge
                NavGestureState.Idle -> null
            }
            val overlay = if (activeFrom != null && state == activeFrom.first) {
                val fromLeftEdge = activeFrom.second
                Modifier.graphicsLayer {
                    val rawProg = currentProgress()
                    if (isIosPlatform) {
                        translationX = rawProg * size.width
                        shadowElevation = 8.dp.toPx() * (1f - rawProg)
                    } else {
                        val prog = StandardDecelerateEasing.transform(rawProg)
                        scaleX = 1f - 0.10f * prog
                        scaleY = 1f - 0.10f * prog
                        translationX = prog * (if (fromLeftEdge) 56.dp.toPx() else 32.dp.toPx())
                        shape = RoundedCornerShape(24.dp * prog)
                        clip = true
                        shadowElevation = 12.dp.toPx() * prog
                    }
                }
            } else {
                Modifier
            }
            Box(Modifier.fillMaxSize().then(overlay)) { content(state) }
        }
    }
}
