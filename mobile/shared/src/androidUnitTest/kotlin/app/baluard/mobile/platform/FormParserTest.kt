package app.baluard.mobile.platform

import android.view.View
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * JVM tests for the extracted form parser (the layering the autofill
 * service and the fallback picker both use). AssistStructure cannot be
 * constructed off-device; the adapter surfaces [FlatField] rows and the
 * parser owns ordering, promotion, ignored ids and target resolution.
 */
class FormParserTest {

    private val pkg = "com.example.app"

    private fun field(
        id: Any?,
        hints: List<String> = emptyList(),
        inputType: Int = 0,
        idEntry: String? = null,
        hint: String? = null,
        text: String? = null,
        htmlAutocomplete: String? = null,
        webDomain: String? = null,
        htmlTag: String? = null,
        htmlType: String? = null,
        htmlName: String? = null,
        htmlId: String? = null,
        editable: Boolean = true,
    ) = FlatField(
        field = FieldView(
            autofillId = id,
            hints = hints,
            inputType = inputType,
            idEntry = idEntry,
            hint = hint,
            text = text,
            htmlAutocomplete = htmlAutocomplete,
            webDomain = webDomain,
            htmlTag = htmlTag,
            htmlType = htmlType,
            htmlName = htmlName,
            htmlId = htmlId,
        ),
        editable = editable,
    )

    private fun parse(vararg fields: FlatField, packageName: String? = pkg, browser: Boolean = false) =
        FormParser.parse(fields.toList(), packageName, browser)

    @Test
    fun usernameAndPasswordBothFill() {
        val form = parse(
            field("u", hints = listOf("username")),
            field("p", hints = listOf("current-password")),
        )
        assertEquals("u", form?.usernameId)
        assertEquals("p", form?.passwordId)
        assertEquals(emptyList(), form?.ignoredIds)
        assertEquals("androidapp://$pkg", form?.target)
    }

    @Test
    fun passwordOnlyPromotesTheEditableFieldAboveIt() {
        val form = parse(
            field("search", idEntry = "search_box", text = "query"),
            field("p", hints = listOf("current-password")),
        )
        assertEquals("search", form?.usernameId)
        assertEquals("p", form?.passwordId)
        assertTrue(form?.ignoredIds?.contains("search") != true)
    }

    @Test
    fun otpFieldIsNeverATargetNorAPromotionCandidate() {
        val form = parse(
            field("otp", htmlAutocomplete = "one-time-code"),
            field("p", hints = listOf("current-password")),
        )
        assertNull(form?.usernameId)
        assertEquals("p", form?.passwordId)
        assertTrue(form?.ignoredIds?.contains("otp") != true)
    }

    @Test
    fun nonEditableOtherFieldsAreNeitherPromotedNorIgnored() {
        val form = parse(
            field("label", idEntry = "title_label", editable = false),
            field("p", hints = listOf("current-password")),
        )
        assertNull(form?.usernameId)
        assertTrue(form?.ignoredIds?.contains("label") != true)
    }

    @Test
    fun firstMatchWinsForRepeatedRoles() {
        val form = parse(
            field("u1", hints = listOf("username")),
            field("u2", hints = listOf("email")),
            field("p", hints = listOf("current-password")),
        )
        assertEquals("u1", form?.usernameId)
    }

    @Test
    fun webDomainTargetBeatsPackageName() {
        val form = parse(
            field("p", hints = listOf("current-password"), webDomain = "accounts.example.com"),
            browser = true,
        )
        assertEquals("https://accounts.example.com", form?.target)
    }

    @Test
    fun nonBrowserIgnoresWebDomain() {
        val form = parse(
            field("p", hints = listOf("current-password"), webDomain = "accounts.example.com"),
            browser = false,
        )
        assertEquals("androidapp://$pkg", form?.target)
    }

    @Test
    fun urlBarTextIsTheTargetFallbackInBrowsers() {
        val form = parse(
            field("url", idEntry = "url_bar", text = "https://login.example.org/signin"),
            field("p", hints = listOf("current-password")),
            browser = true,
        ) ?: error("form expected")
        assertTrue(form.target.startsWith("https://login.example.org"))
    }

    @Test
    fun noCredentialFieldsYieldsNull() {
        assertNull(parse(field("search", idEntry = "search_box")))
    }

    @Test
    fun unrelatedEditableFieldsStayIgnored() {
        val form = parse(
            field("u", hints = listOf("username")),
            field("p", hints = listOf("current-password")),
            field("search", idEntry = "search_box", text = "query"),
        )
        assertEquals(listOf<Any?>("search"), form?.ignoredIds)
    }

    @Test
    fun chromiumVirtualInputIsEditableWithoutClassName() {
        // Chromium FormData.fillViewStructure sends tag "input", no class name.
        assertTrue(
            FormParser.isEditableNode(
                className = null,
                htmlTag = "input",
                autofillType = View.AUTOFILL_TYPE_TEXT,
            ),
        )
    }

    @Test
    fun chromiumInputTagIsCaseInsensitive() {
        assertTrue(
            FormParser.isEditableNode(
                className = null,
                htmlTag = "INPUT",
                autofillType = View.AUTOFILL_TYPE_TEXT,
            ),
        )
    }

    @Test
    fun chromiumInputWithoutTextTypeIsNotEditable() {
        assertFalse(
            FormParser.isEditableNode(
                className = null,
                htmlTag = "input",
                autofillType = View.AUTOFILL_TYPE_NONE,
            ),
        )
    }

    @Test
    fun hiddenInputIsNotEditable() {
        assertFalse(
            FormParser.isEditableNode(
                className = null,
                htmlTag = "input",
                autofillType = View.AUTOFILL_TYPE_TEXT,
                visibility = View.INVISIBLE,
            ),
        )
        assertFalse(
            FormParser.isEditableNode(
                className = null,
                htmlTag = "input",
                autofillType = View.AUTOFILL_TYPE_TEXT,
                visibility = View.GONE,
            ),
        )
    }

    @Test
    fun nativeEditTextKeepsWorkingRegardlessOfVisibility() {
        // Compat structures derive visibility from accessibility; not a gate there.
        assertTrue(
            FormParser.isEditableNode(
                className = "android.widget.EditText",
                htmlTag = null,
                autofillType = View.AUTOFILL_TYPE_TEXT,
                visibility = View.INVISIBLE,
            ),
        )
    }

    @Test
    fun chromiumVirtualDropdownIsNotEditable() {
        assertFalse(
            FormParser.isEditableNode(
                className = null,
                htmlTag = "input",
                autofillType = View.AUTOFILL_TYPE_LIST,
            ),
        )
    }

    @Test
    fun nativeEditTextStaysEditable() {
        assertTrue(
            FormParser.isEditableNode(
                className = "android.widget.EditText",
                htmlTag = null,
                autofillType = View.AUTOFILL_TYPE_TEXT,
            ),
        )
    }

    @Test
    fun nonEditableNodesStayRejected() {
        assertFalse(
            FormParser.isEditableNode(
                className = "android.widget.TextView",
                htmlTag = null,
                autofillType = View.AUTOFILL_TYPE_TEXT,
            ),
        )
        assertFalse(
            FormParser.isEditableNode(
                className = "android.widget.EditText",
                htmlTag = null,
                autofillType = View.AUTOFILL_TYPE_NONE,
            ),
        )
    }

    @Test
    fun chromiumShapedRowsFillInBrowser() {
        val editable = FormParser.isEditableNode(null, "input", View.AUTOFILL_TYPE_TEXT)
        val form = parse(
            field(
                "u",
                hints = listOf("username"),
                htmlTag = "input",
                htmlType = "email",
                htmlName = "email",
                editable = editable,
            ),
            field(
                "p",
                hints = listOf("current-password"),
                htmlTag = "input",
                htmlType = "password",
                htmlName = "password",
                webDomain = "login.example.org",
                editable = editable,
            ),
            browser = true,
        )
        assertEquals("u", form?.usernameId)
        assertEquals("p", form?.passwordId)
        assertEquals("https://login.example.org", form?.target)
    }

    @Test
    fun chromiumRowsWithoutAutocompleteHintsStillClassify() {
        val editable = FormParser.isEditableNode(null, "input", View.AUTOFILL_TYPE_TEXT)
        val form = parse(
            field(
                "u",
                htmlTag = "input",
                htmlType = "text",
                htmlName = "user_login",
                editable = editable,
            ),
            field(
                "p",
                htmlTag = "input",
                htmlType = "password",
                htmlName = "pass",
                editable = editable,
            ),
            browser = true,
        )
        assertEquals("u", form?.usernameId)
        assertEquals("p", form?.passwordId)
    }

    @Test
    fun structureIdsWinOverPinnedIdsPerSlot() {
        val resolved = FormParser.resolveFillIds(
            structureUsername = "su",
            structurePassword = "sp",
            pinnedUsername = "pu",
            pinnedPassword = "pp",
        )
        assertEquals("su", resolved.usernameId)
        assertEquals("sp", resolved.passwordId)
    }

    @Test
    fun missingStructureSlotsFallBackToPinnedIds() {
        val resolved = FormParser.resolveFillIds(
            structureUsername = null,
            structurePassword = "sp",
            pinnedUsername = "pu",
            pinnedPassword = "pp",
        )
        assertEquals("pu", resolved.usernameId)
        assertEquals("sp", resolved.passwordId)
    }

    @Test
    fun absentOnBothSidesStaysNull() {
        val resolved = FormParser.resolveFillIds(null, null, "pu", null)
        assertNull(resolved.usernameId)
        assertNull(resolved.passwordId)
    }
}
