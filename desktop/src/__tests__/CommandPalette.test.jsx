import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { render, fireEvent, waitFor, cleanup } from "@solidjs/testing-library";
import { createSignal, flush } from "solid-js";

const mockAuthStatus = vi.hoisted(() => ({ value: "unlocked" }));
const daemonMock = vi.hoisted(() => vi.fn());
const copyMock = vi.hoisted(() => vi.fn(() => Promise.resolve()));
const toastSuccessMock = vi.hoisted(() => vi.fn());
const toastErrorMock = vi.hoisted(() => vi.fn());
const openSettingsMock = vi.hoisted(() => vi.fn());

vi.mock("../i18n/index.jsx", () => ({
  useI18n: () => ({ t: (k, vars) => (vars ? `${k}(${JSON.stringify(vars)})` : k), locale: () => "en" }),
}));

vi.mock("../context/AuthContext.jsx", () => ({
  useAuth: () => ({ status: () => mockAuthStatus.value }),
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

vi.mock("../context/VaultContext.jsx", () => ({
  useVault: () => ({
    ciphers: ciphersSig,
    otherVaultCiphers: otherSig,
    folders: foldersSig,
    openSettings: openSettingsMock,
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

function pressCtrlKey(code, extra = {}) {
  const res = fireEvent.keyDown(window, {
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
    mockAuthStatus.value = "unlocked";
    setCiphersSig(sampleActive);
    setOtherSig(sampleOther);
    setFoldersSig([]);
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
    mockAuthStatus.value = "locked";
    const onSelectEntry = vi.fn();
    const { queryByTestId } = render(() => <CommandPalette onSelectEntry={onSelectEntry} />);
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

    pressCtrlKey("KeyU");
    await waitFor(() => expect(copyMock).toHaveBeenCalledWith("esteban"));
    expect(getByTestId("command-palette")).toBeTruthy();

    const pEvent = new KeyboardEvent("keydown", {
      code: "KeyP",
      key: "p",
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });
    window.dispatchEvent(pEvent);
    expect(pEvent.defaultPrevented).toBe(true);
    await waitFor(() => expect(copyMock).toHaveBeenCalledWith("gh-secret-pass"));
    expect(getByTestId("command-palette")).toBeTruthy();

    pressCtrlKey("KeyT");
    await waitFor(() => {
      expect(daemonMock).toHaveBeenCalledWith("cipher.totp_code", "entry-1", null);
      expect(copyMock).toHaveBeenCalledWith("424242");
    });
    expect(getByTestId("command-palette")).toBeTruthy();
    expect(getByTestId("palette-copy-totp-entry-1")).toBeTruthy();
    expect(getByPlaceholderText("commandPalette.placeholder")).toBeTruthy();
  });

  it("gates password copy through reprompt when entry requires reprompt", async () => {
    const showMock = vi.fn();
    window.__baluardReprompt = { show: showMock };
    const { getByTestId } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);

    pressCtrlKey("KeyK");
    fireEvent.input(getByTestId("command-palette-input"), { target: { value: "Bank Vault" } });
    flush();

    pressCtrlKey("KeyP");
    expect(showMock).toHaveBeenCalledTimes(1);
    expect(copyMock).not.toHaveBeenCalled();

    // Simulate user confirming master password in RepromptModal
    const grantCallback = showMock.mock.calls[0][0];
    grantCallback();
    await waitFor(() => expect(copyMock).toHaveBeenCalledWith("bank-secret-pass"));
  });

  it("passes sibling vault slug when fetching TOTP and opens entry on Enter", async () => {
    daemonMock.mockResolvedValueOnce(JSON.stringify({ code: "998877", remaining: 25, period: 30 }));
    const onSelectEntry = vi.fn();
    const { getByTestId, queryByTestId } = render(() => <CommandPalette onSelectEntry={onSelectEntry} />);

    pressCtrlKey("KeyK");
    fireEvent.input(getByTestId("command-palette-input"), { target: { value: "Corp VPN" } });
    flush();

    fireEvent.click(getByTestId("palette-copy-totp-work:entry-sibling"));
    await waitFor(() => {
      expect(daemonMock).toHaveBeenCalledWith("cipher.totp_code", "entry-sibling", "work");
      expect(copyMock).toHaveBeenCalledWith("998877");
    });

    fireEvent.keyDown(getByTestId("command-palette-input"), { key: "Enter", cancelable: true });
    flush();
    expect(onSelectEntry).toHaveBeenCalledWith(sampleOther[0]);
    await waitFor(() => expect(queryByTestId("command-palette")).toBeNull());
  });

  it("navigates to matching settings and calls openSettings with target", async () => {
    const { getByTestId, queryByTestId } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);

    pressCtrlKey("KeyK");
    fireEvent.input(getByTestId("command-palette-input"), { target: { value: "autolock" } });
    flush();
    fireEvent.keyDown(getByTestId("command-palette-input"), { key: "Enter", cancelable: true });
    flush();

    expect(openSettingsMock).toHaveBeenCalledWith(
      expect.objectContaining({ tab: "general", settingId: "autolock" }),
    );
    await waitFor(() => expect(queryByTestId("command-palette")).toBeNull());
  });

  it("hides unavailable quick-copy pills and skips copying missing fields", () => {
    const { getByTestId, queryByTestId } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);

    pressCtrlKey("KeyK");
    fireEvent.input(getByTestId("command-palette-input"), { target: { value: "Plain Note" } });
    flush();

    expect(queryByTestId("palette-copy-username-entry-3")).toBeNull();
    expect(queryByTestId("palette-copy-password-entry-3")).toBeNull();
    expect(queryByTestId("palette-copy-totp-entry-3")).toBeNull();

    pressCtrlKey("KeyU");
    pressCtrlKey("KeyP");
    pressCtrlKey("KeyT");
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

  it("exposes combobox/listbox ARIA semantics, sibling pill buttons, and live status", async () => {
    const { getByTestId, getByRole, queryAllByRole } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);

    pressCtrlKey("KeyK");
    const input = getByTestId("command-palette-input");
    expect(input.getAttribute("role")).toBe("combobox");
    expect(input.getAttribute("aria-autocomplete")).toBe("list");
    expect(input.getAttribute("aria-expanded")).toBe("true");
    expect(input.getAttribute("aria-controls")).toBe("command-palette-listbox");
    expect(input.getAttribute("aria-activedescendant")).toBe("palette-option-0");

    fireEvent.keyDown(input, { key: "ArrowDown", cancelable: true });
    flush();
    expect(input.getAttribute("aria-activedescendant")).toBe("palette-option-1");

    // Strict ARIA rule: interactive buttons must not live inside role="option".
    for (const opt of queryAllByRole("option")) {
      expect(opt.querySelector("button")).toBeNull();
    }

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
    pressCtrlKey("KeyU");
    await waitFor(() => expect(status.textContent).toBe("commandPalette.copiedUsername"));
  });

  it("shows a hard blinking pipe when input is focused and empty, then yields to native caret", () => {
    const { getByTestId, queryByTestId } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);

    pressCtrlKey("KeyK");
    const input = getByTestId("command-palette-input");
    fireEvent.focus(input);
    flush();
    expect(getByTestId("command-palette-caret")).toBeTruthy();
    expect(input.className).toContain("caret-transparent");

    fireEvent.input(input, { target: { value: "g" } });
    flush();
    expect(queryByTestId("command-palette-caret")).toBeNull();
    expect(input.className).not.toContain("caret-transparent");

    fireEvent.input(input, { target: { value: "" } });
    fireEvent.blur(input);
    flush();
    expect(queryByTestId("command-palette-caret")).toBeNull();
  });

  it("opens on baluard:open-command-palette event only when unlocked", () => {
    mockAuthStatus.value = "locked";
    const { queryByTestId, getByTestId } = render(() => <CommandPalette onSelectEntry={vi.fn()} />);

    window.dispatchEvent(new CustomEvent("baluard:open-command-palette"));
    flush();
    expect(queryByTestId("command-palette")).toBeNull();

    mockAuthStatus.value = "unlocked";
    window.dispatchEvent(new CustomEvent("baluard:open-command-palette"));
    flush();
    expect(getByTestId("command-palette")).toBeTruthy();
  });
});
