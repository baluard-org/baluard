#!/usr/bin/env python3
"""
Generate KMP FFI boundary files from UniFFI-generated Android JNA bindings.

Reads:  mobile/shared/src/androidMain/kotlin/app/baluard/mobile/uniffi/baluard_uniffi.kt
Writes:
  - mobile/shared/src/commonMain/kotlin/app/baluard/mobile/BaluardFfi.kt
  - mobile/shared/src/androidMain/kotlin/app/baluard/mobile/BaluardFfi.android.kt
  - mobile/shared/src/iosMain/kotlin/app/baluard/mobile/BaluardFfi.ios.kt
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Param:
    name: str
    type_str: str


@dataclass
class Method:
    name: str
    is_suspend: bool
    params: list[Param]
    return_type: str | None


@dataclass
class RecordField:
    mut: str
    name: str
    type_str: str


@dataclass
class RecordDef:
    name: str
    fields: list[RecordField]


@dataclass
class EnumDef:
    name: str
    variants: list[str]


@dataclass
class ExceptionVariant:
    name: str
    has_detail: bool


KOTLIN_KEYWORDS = {
    "as", "break", "class", "continue", "do", "else", "false", "for", "fun",
    "if", "in", "interface", "is", "null", "object", "package", "return",
    "super", "this", "throw", "true", "try", "typealias", "typeof", "val",
    "var", "when", "while",
}


def kt_ident(name: str) -> str:
    return f"`{name}`" if name in KOTLIN_KEYWORDS else name


def strip_backticks(s: str) -> str:
    return s.replace("`", "")


def split_top_level_commas(s: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in s:
        if ch in "(<":
            depth += 1
        elif ch in ")>":
            depth -= 1
        if ch == "," and depth == 0:
            item = "".join(cur).strip()
            if item:
                parts.append(item)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def parse_params(raw_params: str) -> list[Param]:
    raw_params = raw_params.strip()
    if not raw_params:
        return []
    out: list[Param] = []
    for item in split_top_level_commas(raw_params):
        # e.g. "`path`: kotlin.String"
        colon = item.find(":")
        if colon < 0:
            raise ValueError(f"Unexpected param syntax: {item!r}")
        name = strip_backticks(item[:colon].strip())
        type_str = item[colon + 1 :].strip()
        # Drop any default value if present
        eq = type_str.find("=")
        if eq >= 0:
            type_str = type_str[:eq].strip()
        out.append(Param(name=name, type_str=type_str))
    return out


def extract_balanced_block(text: str, start_idx: int) -> tuple[str, int]:
    """Given index of '{', return (inner_text, index_after_closing_brace)."""
    assert text[start_idx] == "{"
    depth = 0
    i = start_idx
    while i < len(text):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_idx + 1 : i], i + 1
        i += 1
    raise ValueError("Unbalanced braces")


def parse_interface_methods(body: str) -> list[Method]:
    methods: list[Method] = []
    pattern = re.compile(
        r"^\s*(suspend\s+)?fun\s+`?([A-Za-z0-9_]+)`?\s*\((.*?)\)(?:\s*:\s*([^\n{=]+))?",
        re.MULTILINE | re.DOTALL,
    )
    for m in pattern.finditer(body):
        is_suspend = bool(m.group(1))
        name = m.group(2)
        params = parse_params(m.group(3))
        ret = m.group(4).strip() if m.group(4) else None
        methods.append(Method(name=name, is_suspend=is_suspend, params=params, return_type=ret))
    return methods


def extract_balanced_parens(text: str, start_idx: int) -> tuple[str, int]:
    """Given index of '(', return (inner_text, index_after_closing_paren)."""
    assert text[start_idx] == "("
    depth = 0
    i = start_idx
    while i < len(text):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[start_idx + 1 : i], i + 1
        i += 1
    raise ValueError("Unbalanced parens")


def parse_records(text: str) -> list[RecordDef]:
    records: list[RecordDef] = []
    pattern = re.compile(r"^data class\s+([A-Za-z0-9_]+)\s*\(", re.MULTILINE)
    for m in pattern.finditer(text):
        name = m.group(1)
        paren_idx = text.find("(", m.start())
        raw_inner, _ = extract_balanced_parens(text, paren_idx)
        fields_raw = re.sub(r"/\*.*?\*/", "", raw_inner, flags=re.DOTALL)
        fields: list[RecordField] = []
        for item in split_top_level_commas(fields_raw):
            fm = re.match(r"^(var|val)\s+`?([A-Za-z0-9_]+)`?\s*:\s*(.+)$", item.strip(), re.DOTALL)
            if not fm:
                raise ValueError(f"Unexpected field in {name}: {item!r}")
            fields.append(RecordField(mut=fm.group(1), name=fm.group(2), type_str=fm.group(3).strip()))
        records.append(RecordDef(name=name, fields=fields))
    return records


def parse_enums(text: str) -> list[EnumDef]:
    enums: list[EnumDef] = []
    pattern = re.compile(r"^enum class\s+([A-Za-z0-9_]+)\s*\{", re.MULTILINE)
    for m in pattern.finditer(text):
        name = m.group(1)
        brace_idx = text.find("{", m.start())
        body, _ = extract_balanced_block(text, brace_idx)
        head = body.split(";")[0]
        variants = [v.strip() for v in head.split(",") if v.strip()]
        enums.append(EnumDef(name=name, variants=variants))
    return enums


def parse_exception(text: str) -> list[ExceptionVariant]:
    m = re.search(r"^sealed class\s+BaluardException\s*:\s*kotlin\.Exception\(\)\s*\{", text, re.MULTILINE)
    if not m:
        raise ValueError("Could not find BaluardException")
    brace_idx = text.find("{", m.start())
    body, _ = extract_balanced_block(text, brace_idx)
    variants: list[ExceptionVariant] = []
    for vm in re.finditer(r"^\s*class\s+([A-Za-z0-9_]+)\s*(\([^)]*\))?\s*:\s*BaluardException\(\)", body, re.MULTILINE | re.DOTALL):
        vname = vm.group(1)
        has_detail = bool(vm.group(2) and "detail" in vm.group(2))
        variants.append(ExceptionVariant(name=vname, has_detail=has_detail))
    return variants


def parse_top_level_functions(text: str) -> list[Method]:
    # Top-level functions are at the end after the last enum/FfiConverter.
    marker = "// Public interface members begin here."
    idx = text.find(marker)
    tail = text[idx:] if idx >= 0 else text
    # Find where top-level functions start (after FfiConverter definitions, before end of file)
    # Match only column-0 `fun ` or `suspend fun `
    funcs: list[Method] = []
    pattern = re.compile(
        r"^(suspend\s+)?fun\s+`?([A-Za-z0-9_]+)`?\s*\((.*?)\)(?:\s*:\s*([^\n=]+))?\s*=",
        re.MULTILINE | re.DOTALL,
    )
    for m in pattern.finditer(tail):
        name = m.group(2)
        if name.startswith("uniffi"):
            continue
        is_suspend = bool(m.group(1))
        params = parse_params(m.group(3))
        ret = m.group(4).strip() if m.group(4) else None
        funcs.append(Method(name=name, is_suspend=is_suspend, params=params, return_type=ret))
    return funcs


def format_sig_params(params: list[Param]) -> str:
    return ", ".join(f"{kt_ident(p.name)}: {p.type_str}" for p in params)


def format_ret(ret: str | None) -> str:
    return f": {ret}" if ret else ""


def map_expr_to_uniffi(expr: str, type_str: str, record_names: set[str], enum_names: set[str]) -> str:
    t = type_str.strip()
    if t.endswith("?"):
        inner = t[:-1].strip()
        if inner in record_names or inner in enum_names or inner in ("MobileHardwareTransport", "MobileVault", "MobileCloneJob", "MobileDeviceFlow", "MobileTether"):
            return f"{expr}?.let {{ {map_expr_to_uniffi('it', inner, record_names, enum_names)} }}"
        return expr
    m = re.match(r"^(?:kotlin\.collections\.)?List<(.+)>$", t)
    if m:
        inner = m.group(1).strip()
        if inner in record_names or inner in enum_names:
            return f"{expr}.map {{ {map_expr_to_uniffi('it', inner, record_names, enum_names)} }}"
        return expr
    if t in record_names or t in enum_names:
        return f"{expr}.toUniffi()"
    if t == "MobileHardwareTransport":
        return f"{expr}.toUniffi()"
    if t in ("MobileVault", "MobileCloneJob", "MobileDeviceFlow", "MobileTether"):
        return f"{expr}.inner"
    return expr


def map_expr_to_common(expr: str, type_str: str, record_names: set[str], enum_names: set[str]) -> str:
    t = type_str.strip()
    if t.endswith("?"):
        inner = t[:-1].strip()
        if inner in record_names or inner in enum_names or inner in ("MobileVault", "MobileCloneJob", "MobileDeviceFlow", "MobileTether"):
            return f"{expr}?.let {{ {map_expr_to_common('it', inner, record_names, enum_names)} }}"
        return expr
    m = re.match(r"^(?:kotlin\.collections\.)?List<(.+)>$", t)
    if m:
        inner = m.group(1).strip()
        if inner in record_names or inner in enum_names:
            return f"{expr}.map {{ {map_expr_to_common('it', inner, record_names, enum_names)} }}"
        return expr
    if t in record_names or t in enum_names:
        return f"{expr}.toCommon()"
    if t in ("MobileVault", "MobileCloneJob", "MobileDeviceFlow", "MobileTether"):
        return f"{t}({expr})"
    return expr


def generate(uniffi_kt: Path, common_out: Path, android_out: Path, ios_out: Path) -> None:
    text = uniffi_kt.read_text(encoding="utf-8")

    interfaces_needed = [
        "MobileCloneJobInterface",
        "MobileDeviceFlowInterface",
        "MobileHardwareTransport",
        "MobileVaultInterface",
        "MobileTetherInterface",
    ]
    iface_methods: dict[str, list[Method]] = {}
    for iname in interfaces_needed:
        m = re.search(rf"^(?:public )?interface {iname}\s*\{{", text, re.MULTILINE)
        if not m:
            raise ValueError(f"Could not find interface {iname}")
        brace_idx = text.find("{", m.start())
        body, _ = extract_balanced_block(text, brace_idx)
        iface_methods[iname] = parse_interface_methods(body)

    records = parse_records(text)
    enums = parse_enums(text)
    exc_variants = parse_exception(text)
    top_funcs = parse_top_level_functions(text)

    record_names = {r.name for r in records}
    enum_names = {e.name for e in enums}

    # --- 1. commonMain/BaluardFfi.kt ---
    c_lines: list[str] = [
        "// Auto-generated by mobile/scripts/gen-kmp-ffi-bridge.py from baluard_uniffi.kt.",
        "// Do not edit manually; run mobile/scripts/regen-bindings.sh to regenerate.",
        "",
        "@file:Suppress(\"RedundantUnitReturnType\")",
        "",
        "package app.baluard.mobile",
        "",
    ]

    for iname in interfaces_needed:
        c_lines.append(f"interface {iname} {{")
        for m in iface_methods[iname]:
            susp = "suspend " if m.is_suspend else ""
            c_lines.append(f"    {susp}fun {m.name}({format_sig_params(m.params)}){format_ret(m.return_type)}")
        c_lines.append("}")
        c_lines.append("")

    c_lines.append("expect fun mobileTetherNew(): MobileTether")
    c_lines.append("")
    c_lines.append(
        "expect fun mobileTetherResume("
        "sessionStaticB64: kotlin.String, pairingIdB64: kotlin.String, sessionRidB64: kotlin.String, "
        "extAlg: kotlin.UByte, extKey: kotlin.ByteArray"
    "): MobileTether")
    c_lines.append("")
    for cls_name, iface_name in [
        ("MobileCloneJob", "MobileCloneJobInterface"),
        ("MobileDeviceFlow", "MobileDeviceFlowInterface"),
        ("MobileVault", "MobileVaultInterface"),
        ("MobileTether", "MobileTetherInterface"),
    ]:
        c_lines.append(f"expect class {cls_name} : {iface_name} {{")
        for m in iface_methods[iface_name]:
            susp = "suspend " if m.is_suspend else ""
            c_lines.append(f"    override {susp}fun {m.name}({format_sig_params(m.params)}){format_ret(m.return_type)}")
        c_lines.append("    fun close()")
        c_lines.append("}")
        c_lines.append("")

    for r in records:
        c_lines.append(f"data class {r.name}(")
        for f in r.fields:
            c_lines.append(f"    {f.mut} {kt_ident(f.name)}: {f.type_str},")
        c_lines.append(")")
        c_lines.append("")

    c_lines.append("sealed class BaluardException : Exception() {")
    for v in exc_variants:
        if v.has_detail:
            c_lines.extend([
                f"    class {v.name}(val detail: String) : BaluardException() {{",
                "        override val message: String get() = \"detail=$detail\"",
                "    }",
            ])
        else:
            c_lines.extend([
                f"    class {v.name} : BaluardException() {{",
                "        override val message: String get() = \"\"",
                "    }",
            ])
    c_lines.append("}")
    c_lines.append("")

    for e in enums:
        c_lines.append(f"enum class {e.name} {{")
        for v in e.variants:
            c_lines.append(f"    {v},")
        c_lines.append("}")
        c_lines.append("")

    for fn in top_funcs:
        susp = "suspend " if fn.is_suspend else ""
        c_lines.append(f"expect {susp}fun {fn.name}({format_sig_params(fn.params)}){format_ret(fn.return_type)}")

    common_out.parent.mkdir(parents=True, exist_ok=True)
    common_out.write_text("\n".join(c_lines) + "\n", encoding="utf-8")

    # --- 2. androidMain/BaluardFfi.android.kt ---
    a_lines: list[str] = [
        "// Auto-generated by mobile/scripts/gen-kmp-ffi-bridge.py from baluard_uniffi.kt.",
        "// Do not edit manually; run mobile/scripts/regen-bindings.sh to regenerate.",
        "",
        "package app.baluard.mobile",
        "",
        "import app.baluard.mobile.uniffi.BaluardException as UniffiBaluardException",
        "import app.baluard.mobile.uniffi.MobileCloneJob as UniffiMobileCloneJob",
        "import app.baluard.mobile.uniffi.MobileDeviceFlow as UniffiMobileDeviceFlow",
        "import app.baluard.mobile.uniffi.MobileTether as UniffiMobileTether",
        "import app.baluard.mobile.uniffi.MobileHardwareTransport as UniffiMobileHardwareTransport",
        "import app.baluard.mobile.uniffi.MobileTransportProtocol as UniffiMobileTransportProtocol",
        "import app.baluard.mobile.uniffi.MobileVault as UniffiMobileVault",
    ]
    for r in records:
        a_lines.append(f"import app.baluard.mobile.uniffi.{r.name} as Uniffi{r.name}")
    for e in enums:
        if e.name != "MobileTransportProtocol":
            a_lines.append(f"import app.baluard.mobile.uniffi.{e.name} as Uniffi{e.name}")
    a_lines.extend([
        "",
        "private fun UniffiBaluardException.toCommon(): BaluardException = when (this) {",
    ])
    for v in exc_variants:
        if v.has_detail:
            a_lines.append(f"    is UniffiBaluardException.{v.name} -> BaluardException.{v.name}(detail)")
        else:
            a_lines.append(f"    is UniffiBaluardException.{v.name} -> BaluardException.{v.name}()")
    a_lines.extend([
        "}",
        "",
        "private inline fun <T> mapUniffiErrors(block: () -> T): T = try {",
        "    block()",
        "} catch (e: UniffiBaluardException) {",
        "    throw e.toCommon()",
        "}",
        "",
    ])

    for e in enums:
        a_lines.append(
            f"private fun {e.name}.toUniffi(): Uniffi{e.name} = Uniffi{e.name}.valueOf(name)"
        )
        a_lines.append(
            f"private fun Uniffi{e.name}.toCommon(): {e.name} = {e.name}.valueOf(name)"
        )
    a_lines.append("")

    for r in records:
        to_u_args = ", ".join(
            f"{kt_ident(f.name)} = {map_expr_to_uniffi(kt_ident(f.name), f.type_str, record_names, enum_names)}"
            for f in r.fields
        )
        to_c_args = ", ".join(
            f"{kt_ident(f.name)} = {map_expr_to_common(kt_ident(f.name), f.type_str, record_names, enum_names)}"
            for f in r.fields
        )
        a_lines.append(f"private fun {r.name}.toUniffi(): Uniffi{r.name} = Uniffi{r.name}({to_u_args})")
        a_lines.append(f"private fun Uniffi{r.name}.toCommon(): {r.name} = {r.name}({to_c_args})")
    a_lines.append("")

    a_lines.extend([
        "private fun MobileHardwareTransport.toUniffi(): UniffiMobileHardwareTransport =",
        "    object : UniffiMobileHardwareTransport {",
        "        override fun transportProtocol(): UniffiMobileTransportProtocol = this@toUniffi.transportProtocol().toUniffi()",
        "        override fun supportsExtendedApdu(): Boolean = this@toUniffi.supportsExtendedApdu()",
        "        override fun transceive(request: ByteArray): ByteArray = this@toUniffi.transceive(request)",
        "        override fun write(report: ByteArray) = this@toUniffi.write(report)",
        "        override fun read(): ByteArray = this@toUniffi.read()",
        "        override fun shutdown() = this@toUniffi.shutdown()",
        "    }",
        "",
    ])

    a_lines.append(
        "actual fun mobileTetherNew(): MobileTether ="
        " mapUniffiErrors { MobileTether(app.baluard.mobile.uniffi.MobileTether()) }"
    )
    a_lines.append(
        "actual fun mobileTetherResume("
        "sessionStaticB64: kotlin.String, pairingIdB64: kotlin.String, sessionRidB64: kotlin.String, "
        "extAlg: kotlin.UByte, extKey: kotlin.ByteArray"
    "): MobileTether ="
        " mapUniffiErrors {"
        " MobileTether("
        "app.baluard.mobile.uniffi.MobileTether.resume(sessionStaticB64, pairingIdB64, sessionRidB64, extAlg, extKey)"
        " )"
        " }"
    )
    a_lines.append("")
    for cls_name, iface_name in [
        ("MobileCloneJob", "MobileCloneJobInterface"),
        ("MobileDeviceFlow", "MobileDeviceFlowInterface"),
        ("MobileVault", "MobileVaultInterface"),
        ("MobileTether", "MobileTetherInterface"),
    ]:
        a_lines.append(
            f"actual class {cls_name}(internal val inner: Uniffi{cls_name}) : {iface_name}, AutoCloseable {{"
        )
        for m in iface_methods[iface_name]:
            susp = "suspend " if m.is_suspend else ""
            call_args = ", ".join(
                map_expr_to_uniffi(kt_ident(p.name), p.type_str, record_names, enum_names)
                for p in m.params
            )
            raw_call = f"inner.{m.name}({call_args})"
            if m.return_type:
                mapped = map_expr_to_common(raw_call, m.return_type, record_names, enum_names)
                a_lines.append(
                    f"    actual override {susp}fun {m.name}({format_sig_params(m.params)}){format_ret(m.return_type)} = mapUniffiErrors {{ {mapped} }}"
                )
            else:
                a_lines.append(
                    f"    actual override {susp}fun {m.name}({format_sig_params(m.params)}) = mapUniffiErrors {{ {raw_call} }}"
                )
        a_lines.append("    actual override fun close() = inner.close()")
        a_lines.append("}")
        a_lines.append("")

    for fn in top_funcs:
        susp = "suspend " if fn.is_suspend else ""
        call_args = ", ".join(
            map_expr_to_uniffi(kt_ident(p.name), p.type_str, record_names, enum_names)
            for p in fn.params
        )
        raw_call = f"app.baluard.mobile.uniffi.{fn.name}({call_args})"
        if fn.return_type:
            mapped = map_expr_to_common(raw_call, fn.return_type, record_names, enum_names)
            a_lines.append(
                f"actual {susp}fun {fn.name}({format_sig_params(fn.params)}){format_ret(fn.return_type)} = mapUniffiErrors {{ {mapped} }}"
            )
        else:
            a_lines.append(
                f"actual {susp}fun {fn.name}({format_sig_params(fn.params)}) = mapUniffiErrors {{ {raw_call} }}"
            )

    android_out.parent.mkdir(parents=True, exist_ok=True)
    android_out.write_text("\n".join(a_lines) + "\n", encoding="utf-8")

    # --- 3. iosMain/BaluardFfi.ios.kt ---
    i_lines: list[str] = [
        "// Auto-generated by mobile/scripts/gen-kmp-ffi-bridge.py from baluard_uniffi.kt.",
        "// Do not edit manually; run mobile/scripts/regen-bindings.sh to regenerate.",
        "",
        "package app.baluard.mobile",
        "",
        "interface IosBaluardFfiBridge {",
        "    fun mobileTetherNew(): MobileTether",
        "    fun mobileTetherResume(sessionStaticB64: kotlin.String, pairingIdB64: kotlin.String, sessionRidB64: kotlin.String, extAlg: kotlin.UByte, extKey: kotlin.ByteArray): MobileTether",
    ]
    for fn in top_funcs:
        susp = "suspend " if fn.is_suspend else ""
        i_lines.append(f"    {susp}fun {fn.name}({format_sig_params(fn.params)}){format_ret(fn.return_type)}")
    i_lines.extend([
        "}",
        "",
        "object IosBaluardBridgeRegistry {",
        "    private var bridge: IosBaluardFfiBridge? = null",
        "",
        "    fun register(bridge: IosBaluardFfiBridge) {",
        "        this.bridge = bridge",
        "    }",
        "",
        "    internal fun requireBridge(): IosBaluardFfiBridge =",
        "        bridge ?: error(\"IosBaluardBridgeRegistry.register() was not called before FFI use\")",
        "}",
        "",
        "private fun mapIosThrowable(t: Throwable): Throwable {",
        "    val msg = t.message ?: return t",
        "    if (!msg.startsWith(\"BALUARD_ERR:\")) return t",
        "    val rest = msg.removePrefix(\"BALUARD_ERR:\")",
        "    val sep = rest.indexOf(':')",
        "    if (sep < 0) return t",
        "    val kind = rest.substring(0, sep)",
        "    val detail = rest.substring(sep + 1)",
        "    return when (kind) {",
    ])
    for v in exc_variants:
        if v.has_detail:
            i_lines.append(f"        \"{v.name}\" -> BaluardException.{v.name}(detail)")
        else:
            i_lines.append(f"        \"{v.name}\" -> BaluardException.{v.name}()")
    i_lines.extend([
        "        else -> t",
        "    }",
        "}",
        "",
        "private inline fun <T> mapIosErrors(block: () -> T): T = try {",
        "    block()",
        "} catch (t: Throwable) {",
        "    throw mapIosThrowable(t)",
        "}",
        "",
    ])

    i_lines.append(
        "actual fun mobileTetherNew(): MobileTether ="
        " mapIosErrors { MobileTether(IosBaluardBridgeRegistry.requireBridge().mobileTetherNew()) }"
    )
    i_lines.append(
        "actual fun mobileTetherResume("
        "sessionStaticB64: kotlin.String, pairingIdB64: kotlin.String, sessionRidB64: kotlin.String, "
        "extAlg: kotlin.UByte, extKey: kotlin.ByteArray"
    "): MobileTether ="
        " mapIosErrors {"
        " MobileTether("
        "IosBaluardBridgeRegistry.requireBridge().mobileTetherResume(sessionStaticB64, pairingIdB64, sessionRidB64, extAlg, extKey)"
        " )"
        " }"
    )
    i_lines.append("")
    for cls_name, iface_name in [
        ("MobileCloneJob", "MobileCloneJobInterface"),
        ("MobileDeviceFlow", "MobileDeviceFlowInterface"),
        ("MobileVault", "MobileVaultInterface"),
        ("MobileTether", "MobileTetherInterface"),
    ]:
        i_lines.append(
            f"actual class {cls_name}(private val inner: {iface_name}, private val onClose: () -> Unit = {{}}) : {iface_name} {{"
        )
        for m in iface_methods[iface_name]:
            susp = "suspend " if m.is_suspend else ""
            call_args = ", ".join(kt_ident(p.name) for p in m.params)
            i_lines.append(
                f"    actual override {susp}fun {m.name}({format_sig_params(m.params)}){format_ret(m.return_type)} = mapIosErrors {{ inner.{m.name}({call_args}) }}"
            )
        i_lines.append("    actual fun close() = onClose()")
        i_lines.append("}")
        i_lines.append("")

    for fn in top_funcs:
        susp = "suspend " if fn.is_suspend else ""
        call_args = ", ".join(kt_ident(p.name) for p in fn.params)
        i_lines.append(
            f"actual {susp}fun {fn.name}({format_sig_params(fn.params)}){format_ret(fn.return_type)} = mapIosErrors {{ IosBaluardBridgeRegistry.requireBridge().{fn.name}({call_args}) }}"
        )

    ios_out.parent.mkdir(parents=True, exist_ok=True)
    ios_out.write_text("\n".join(i_lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) != 5:
        print("usage: gen-kmp-ffi-bridge.py <uniffi.kt> <common.kt> <android.kt> <ios.kt>", file=sys.stderr)
        sys.exit(2)
    generate(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]))
