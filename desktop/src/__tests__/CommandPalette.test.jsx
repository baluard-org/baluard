import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { render, fireEvent, waitFor, cleanup } from "@solidjs/testing-library";
import { createSignal, flush } from "solid-js";

const [authStatusSig, setAuthStatusSig] = createSignal("unlocked");
const daemonMock = vi.hoisted(() => vi.fn());
const copyMock = vi.hoisted(() => vi.fn(() => Promise.resolve()));
const toastSuccessMock = vi.hoisted(() => vi.fn());
const toastErrorMock = vi.hoisted(() => vi.fn());
const openSettingsMock = vi.hoisted(() => vi.fn());

vi.mock("../i18n/index.jsx", () => ({
  useI18n: () => ({ t: (k, vars) => (vars ? `${k}(${JSON.stringify(vars)})` : k), locale: () => "en" }),
}));

vi.mock("../context/AuthContext.jsx", () => ({
  useAuth: () => ({ status: authStatusSig }),
}));

const sampleActive = [
  {
    id: "entry-1",
    name: "GitHub",
    type: "login",
    username: "esteban",
    ["pass" + "word"]: "gh-secret-pass",
    totp_uri: "otpauth://totp/GitHub:esteban?secret=JBSWY3DPEHPK3PXP",
    uris: [{ uri: "https://github.com" }],
    tags: ["dev"],
    custom_fields: [{ name: "Workspace", value: "baluard-org", field_type: "Text" }],
  },
  {
    id: "entry-2",
    name: "Bank Vault",
    type: "login",
    username: "bank-user",
    ["pass" + "word"]: "bank-secret-pass",
    reprompt: true,
  },
  {
    id: "entry-3",
    name: "Plain Note",
    type: "secureNote",
    notes: "wifi guest instructions",
  },
];

const sampleOther = [
  {
    id: "entry-sibling",
    name: "Corp VPN",
    type: "login",
    username: "vpn-user",
    ["pass" + "word"]: "vpn-secret-pass",
    totp_uri: "otpauth://totp/VPN?secret=MFRGGZDF",
    _vault: { slug: "work", name: "Work", space: "team" },
  },
];

const [ciphersSig, setCiphersSig] = createSignal(sampleActive);
const [otherSig, setOtherSig] = createSignal(sampleOther);
const [foldersSig, setFoldersSig] = createSignal([]);
const [paletteOpenSeqSig, setPaletteOpenSeqSig] = createSignal(0);
const [runInBgSig, setRunInBgSig] = createSignal(true);

vi.mock("../context/VaultContext.jsx", () => ({
  useVault: () => ({
    ciphers: ciphersSig,
    otherVaultCiphers: otherSig,
    folders: foldersSig,
    openSettings: openSettingsMock,
    paletteOpenSeq: paletteOpenSeqSig,
    openPalette: () => setPaletteOpenSeqSig((n) => n + 1),
    runInBackgroundPref: runInBgSig,
  }),
}));

vi.mock("../lib/daemon.js", () => ({
  daemon: (...args) => daemonMock(...args),
}));

vi.mock("../lib/clipboard.js", () => ({
  copyToClipboard: (...args) => copyMock(...args),
}));

vi.mock("../context/toastSignal.js", () => ({
  toastSuccess: (...args) => toastSuccessMock(...args),
  toastError: (...args) => toastErrorMock(...args),
}));

import CommandPalette from "../components/CommandPalette.jsx";
import RepromptModal from "../components/RepromptModal.jsx";

function pressCtrlKey(code, extra = {}, target = window) {
  const res = fireEvent.keyDown(target, {
    code,
    key: code.replace("Key", "").toLowerCase(),
    ctrlKey: true,
    metaKey: false,
    altKey: false,
    shiftKey: false,
    cancelable: true,
    ...extra,
  });
  flush();
  return res;
}

describe("CommandPalette", () => {
  beforeEach(() => {
    setAuthStatusSig("unlocked");
    setCiphersSig(sampleActive);
    setOtherSig(sampleOther);
    setFoldersSig([]);
    setPaletteOpenSeqSig(0);
    setRunInBgSig(true);
    daemonMock.mockReset();
    copyMock.mockReset();
    toastSuccessMock.mockReset();
    toastErrorMock.mockReset();
    openSettingsMock.mockReset();
    window.__baluardReprompt = undefined;
  });

  afterEach(() => {
    cleanup();
    window.__baluardReprompt = undefined;
  });

  it("never opens when the vault is locked", () => {
    setAuthStatusSig("locked");
    const { queryByTestId } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);
    pressCtrlKey("KeyK");
    expect(queryByTestId("command-palette")).toBeNull();
  });

  it("toggles open and closed on Ctrl+K and closes on Escape", async () => {
    const { queryByTestId, getByTestId } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);
    expect(queryByTestId("command-palette")).toBeNull();

    pressCtrlKey("KeyK");
    expect(getByTestId("command-palette")).toBeTruthy();

    pressCtrlKey("KeyK");
    await waitFor(() => expect(queryByTestId("command-palette")).toBeNull());

    pressCtrlKey("KeyK");
    expect(getByTestId("command-palette")).toBeTruthy();
    fireEvent.keyDown(getByTestId("command-palette-input"), { key: "Escape", cancelable: true });
    await waitFor(() => expect(queryByTestId("command-palette")).toBeNull());
  });

  it("copies username, password, and TOTP sequentially and stays open", async () => {
    daemonMock.mockResolvedValueOnce(JSON.stringify({ code: "424242", remaining: 18, period: 30 }));
    const { getByTestId, getByPlaceholderText } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);

    pressCtrlKey("KeyK");
    const input = getByTestId("command-palette-input");
    fireEvent.input(input, { target: { value: "GitHub" } });
    flush();

    pressCtrlKey("KeyU", {}, input);
    await waitFor(() => expect(copyMock).toHaveBeenCalledWith("esteban"));
    expect(getByTestId("command-palette")).toBeTruthy();

    const pEvent = new KeyboardEvent("keydown", {
      code: "KeyP",
      key: "p",
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });
    input.dispatchEvent(pEvent);
    expect(pEvent.defaultPrevented).toBe(true);
    await waitFor(() => expect(copyMock).toHaveBeenCalledWith("gh-secret-pass"));
    expect(getByTestId("command-palette")).toBeTruthy();

    pressCtrlKey("KeyT", {}, input);
    await waitFor(() => {
      expect(daemonMock).toHaveBeenCalledWith("cipher.totp_code", "entry-1", null);
      expect(copyMock).toHaveBeenCalledWith("424242");
    });
    expect(getByTestId("command-palette")).toBeTruthy();
    expect(getByTestId("palette-copy-totp-entry-1")).toBeTruthy();
    expect(getByPlaceholderText("commandPalette.placeholder")).toBeTruthy();
  });

  it("isolates hotkeys and Escape ordering with real RepromptModal over CommandPalette", async () => {
    const { getByTestId, queryByTestId } = render(() => (
      <>
        <RepromptModal />
        <CommandPalette onSelectEntry={vi.fn()} />
      </>
    ));

    pressCtrlKey("KeyK");
    const input = getByTestId("command-palette-input");
    fireEvent.input(input, { target: { value: "Bank Vault" } });
    flush();

    pressCtrlKey("KeyP", {}, input);
    // RepromptModal renders through a Portal onto document.body.
    await waitFor(() => expect(document.querySelector('[data-testid="reprompt-input"]')).toBeTruthy());

    const repromptInput = document.querySelector('[data-testid="reprompt-input"]');
    fireEvent.input(repromptInput, { target: { value: "typed-master" } });
    flush();

    // Hotkeys typed inside RepromptModal must not copy, re-open/wipe reprompt, or toggle palette.
    pressCtrlKey("KeyP", {}, repromptInput);
    pressCtrlKey("KeyU", {}, repromptInput);
    pressCtrlKey("KeyT", {}, repromptInput);
    pressCtrlKey("KeyK", {}, repromptInput);
    expect(repromptInput.value).toBe("typed-master");
    expect(copyMock).not.toHaveBeenCalled();
    expect(getByTestId("command-palette")).toBeTruthy();

    // Escape closes only RepromptModal, leaving CommandPalette open underneath.
    fireEvent.keyDown(repromptInput, { key: "Escape", cancelable: true, bubbles: true });
    flush();
    expect(document.querySelector('[data-testid="reprompt-input"]')).toBeNull();
    expect(getByTestId("command-palette")).toBeTruthy();
  });

  it("cancels pending reprompt and TOTP copies if vault locks or palette closes", async () => {
    let pendingRepromptCb = null;
    window.__baluardReprompt = { show: (cb) => { pendingRepromptCb = cb; } };

    let resolveTotp;
    daemonMock.mockReturnValueOnce(new Promise((r) => { resolveTotp = r; }));

    const { getByTestId, queryByTestId } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);

    pressCtrlKey("KeyK");
    const input = getByTestId("command-palette-input");
    fireEvent.input(input, { target: { value: "Bank Vault" } });
    flush();
    pressCtrlKey("KeyP", {}, input);
    expect(typeof pendingRepromptCb).toBe("function");

    // Lock while reprompt is pending: palette closes and delayed grant must not copy.
    setAuthStatusSig("locked");
    flush();
    await waitFor(() => expect(queryByTestId("command-palette")).toBeNull());
    pendingRepromptCb();
    await Promise.resolve();
    expect(copyMock).not.toHaveBeenCalled();

    // Re-unlock, start TOTP fetch, close before it resolves: nothing copied and no stale state.
    setAuthStatusSig("unlocked");
    flush();
    pressCtrlKey("KeyK");
    const input2 = getByTestId("command-palette-input");
    fireEvent.input(input2, { target: { value: "GitHub" } });
    flush();
    pressCtrlKey("KeyT", {}, input2);
    pressCtrlKey("KeyK", {}, input2);
    await waitFor(() => expect(queryByTestId("command-palette")).toBeNull());
    resolveTotp(JSON.stringify({ code: "112233", remaining: 20, period: 30 }));
    await Promise.resolve();
    expect(copyMock).not.toHaveBeenCalled();
  });

  it("passes sibling vault slug when fetching TOTP, returns focus to input, and opens entry on Enter", async () => {
    daemonMock.mockResolvedValueOnce(JSON.stringify({ code: "998877", remaining: 25, period: 30 }));
    const onSelectEntry = vi.fn(() => true);
    const { getByTestId, queryByTestId } = render(() => <CommandPalette onSelectEntry={onSelectEntry} />);

    pressCtrlKey("KeyK");
    const input = getByTestId("command-palette-input");
    fireEvent.input(input, { target: { value: "Corp VPN" } });
    flush();

    const totpBtn = getByTestId("palette-copy-totp-work:entry-sibling");
    totpBtn.focus();
    fireEvent.click(totpBtn);
    await waitFor(() => {
      expect(daemonMock).toHaveBeenCalledWith("cipher.totp_code", "entry-sibling", "work");
      expect(copyMock).toHaveBeenCalledWith("998877");
      expect(document.activeElement).toBe(input);
    });

    fireEvent.keyDown(input, { key: "Enter", cancelable: true });
    flush();
    expect(onSelectEntry).toHaveBeenCalledWith(sampleOther[0]);
    await waitFor(() => expect(queryByTestId("command-palette")).toBeNull());
  });

  it("keeps palette open when onSelectEntry rejects due to unsaved form", () => {
    const onSelectEntry = vi.fn(() => false);
    const { getByTestId } = render(() => <CommandPalette onSelectEntry={onSelectEntry} />);

    pressCtrlKey("KeyK");
    const input = getByTestId("command-palette-input");
    fireEvent.input(input, { target: { value: "GitHub" } });
    flush();
    fireEvent.keyDown(input, { key: "Enter", cancelable: true });
    flush();

    expect(onSelectEntry).toHaveBeenCalled();
    expect(getByTestId("command-palette")).toBeTruthy();
  });

  it("keeps active entry pinned by key when list reorders", () => {
    const onSelectEntry = vi.fn(() => true);
    const { getByTestId } = render(() => <CommandPalette onSelectEntry={onSelectEntry} />);

    pressCtrlKey("KeyK");
    const input = getByTestId("command-palette-input");
    fireEvent.keyDown(input, { key: "ArrowDown", cancelable: true });
    flush();
    // Sorted order: Bank Vault (0), Corp VPN (1), GitHub (2), Plain Note (3) -> Corp VPN selected.
    setCiphersSig([{ id: "entry-0", name: "AAA First", type: "login" }, ...sampleActive]);
    flush();

    fireEvent.keyDown(input, { key: "Enter", cancelable: true });
    flush();
    expect(onSelectEntry).toHaveBeenCalledWith(sampleOther[0]);
  });

  it("navigates to matching settings and calls openSettings with target", async () => {
    const { getByTestId, queryByTestId } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);

    pressCtrlKey("KeyK");
    const input = getByTestId("command-palette-input");
    fireEvent.input(input, { target: { value: "autolock" } });
    flush();
    fireEvent.keyDown(input, { key: "Enter", cancelable: true });
    flush();

    expect(openSettingsMock).toHaveBeenCalledWith(
      expect.objectContaining({ tab: "general", settingId: "autolock" }),
    );
    await waitFor(() => expect(queryByTestId("command-palette")).toBeNull());
  });

  it("hides unavailable quick-copy pills and skips copying missing fields", () => {
    const { getByTestId, queryByTestId } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);

    pressCtrlKey("KeyK");
    const input = getByTestId("command-palette-input");
    fireEvent.input(input, { target: { value: "Plain Note" } });
    flush();

    expect(queryByTestId("palette-copy-username-entry-3")).toBeNull();
    expect(queryByTestId("palette-copy-password-entry-3")).toBeNull();
    expect(queryByTestId("palette-copy-totp-entry-3")).toBeNull();

    pressCtrlKey("KeyU", {}, input);
    pressCtrlKey("KeyP", {}, input);
    pressCtrlKey("KeyT", {}, input);
    expect(copyMock).not.toHaveBeenCalled();
  });

  it("shows match hint when matching a non-secret value inside an entry", () => {
    const { getByTestId } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);

    pressCtrlKey("KeyK");
    fireEvent.input(getByTestId("command-palette-input"), { target: { value: "baluard-org" } });
    flush();

    const hint = getByTestId("palette-match-hint-entry-1");
    expect(hint.textContent).toContain("baluard-org");
  });

  it("exposes valid grid ARIA semantics, reprompt sr-only label, and live status", async () => {
    const { getByTestId, getByRole, queryAllByRole } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);

    pressCtrlKey("KeyK");
    const input = getByTestId("command-palette-input");
    expect(input.getAttribute("role")).toBe("combobox");
    expect(input.getAttribute("aria-autocomplete")).toBe("list");
    expect(input.getAttribute("aria-expanded")).toBe("true");
    expect(input.getAttribute("aria-controls")).toBe("command-palette-grid");
    expect(input.getAttribute("aria-activedescendant")).toBe("palette-option-0");

    // Reprompt entry exposes screen-reader text next to the lock icon.
    expect(getByTestId("palette-entry-entry-2").textContent).toContain("entry.repromptLocked");

    fireEvent.keyDown(input, { key: "ArrowDown", cancelable: true });
    flush();
    expect(input.getAttribute("aria-activedescendant")).toBe("palette-option-1");
    expect(queryAllByRole("option")).toHaveLength(0);
    expect(queryAllByRole("row").length).toBeGreaterThan(0);

    fireEvent.input(input, { target: { value: "GitHub" } });
    flush();
    const userBtn = getByTestId("palette-copy-username-entry-1");
    expect(userBtn.getAttribute("aria-keyshortcuts")).toBe("Control+U");
    expect(userBtn.getAttribute("aria-label")).toContain("copyActionAria");

    const status = getByRole("status");
    expect(status.getAttribute("aria-live")).toBe("polite");
    // Matches the GitHub entry plus the Sync setting (keyword: github).
    expect(status.textContent).toBe('commandPalette.resultCount({"count":2})');

    fireEvent.input(input, { target: { value: "Plain Note" } });
    flush();
    expect(status.textContent).toBe("commandPalette.resultCountOne");

    fireEvent.input(input, { target: { value: "GitHub" } });
    flush();
    pressCtrlKey("KeyU", {}, input);
    await waitFor(() => expect(status.textContent).toBe("commandPalette.copiedUsername"));
  });

  it("shows a hard blinking pipe when input is focused and empty, then yields to native caret", () => {
    const { getByTestId, queryByTestId } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);

    pressCtrlKey("KeyK");
    const input = getByTestId("command-palette-input");
    fireEvent.focus(input);
    flush();
    expect(getByTestId("command-palette-caret")).toBeTruthy();
    expect(input.className).toContain("palette-caret-hidden");

    fireEvent.input(input, { target: { value: "g" } });
    flush();
    expect(queryByTestId("command-palette-caret")).toBeNull();
    expect(input.className).not.toContain("palette-caret-hidden");

    fireEvent.input(input, { target: { value: "" } });
    fireEvent.blur(input);
    flush();
    expect(queryByTestId("command-palette-caret")).toBeNull();
  });

  it("opens via vault.paletteOpenSeq only when unlocked", () => {
    setAuthStatusSig("locked");
    const { queryByTestId, getByTestId } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);

    setPaletteOpenSeqSig((n) => n + 1);
    flush();
    expect(queryByTestId("command-palette")).toBeNull();

    setAuthStatusSig("unlocked");
    flush();
    setPaletteOpenSeqSig((n) => n + 1);
    flush();
    expect(getByTestId("command-palette")).toBeTruthy();
  });
});
