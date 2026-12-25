package app.baluard.mobile.platform

/** User's answer to the AccessibilityService prominent disclosure. */
enum class AccessibilityFillConsent { UNASKED, GRANTED, DECLINED }

/**
 * Accessibility fill feature gate (Phase 6.5, planandroid-accessibility-tile).
 * Baluard-side opt-in: the system accessibility switch alone does nothing.
 * Prefs live in app-sandbox storage readable from both the main process and
 * the `:autofill` process; the service checks the flag on every event.
 */
expect object AccessibilityFill {
    /** True on Android where the accessibility fallback exists. */
    fun isSupported(): Boolean

    /** Baluard-side opt-in flag. Default OFF. */
    fun enabled(): Boolean

    fun setEnabled(enabled: Boolean)

    /** Disclosure answer. UNASKED forces the disclosure again after an update. */
    fun consent(): AccessibilityFillConsent

    fun setConsent(consent: AccessibilityFillConsent)

    /** Whether the user hid the home setup card. */
    fun cardDismissed(): Boolean

    fun setCardDismissed(dismissed: Boolean)

    /** Whether the system currently has Baluard's accessibility service on. */
    fun serviceEnabledInSystem(): Boolean

    /** Open the system Accessibility settings screen. */
    fun openSystemA11ySettings()
}

fun AccessibilityFill.acceptDisclosure() {
    setConsent(AccessibilityFillConsent.GRANTED)
    setEnabled(true)
    setCardDismissed(false)
}

fun AccessibilityFill.declineDisclosure() {
    setConsent(AccessibilityFillConsent.DECLINED)
    setEnabled(false)
}
