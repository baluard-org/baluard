package app.baluard.mobile.platform

actual fun openCredentialProviderSettings(): Boolean {
    AutofillRole.requestRole()
    return true
}
