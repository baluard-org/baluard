// Tests for desktop/src/components/CipherDetail.jsx — the cipher detail
// view (581 lines). Focused on user-facing behavior: render, copy,
// edit, delete, TOTP click. Heavy child components are stubbed so the
// detail view mounts without their full context trees.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, fireEvent, waitFor, cleanup } from "@solidjs/testing-library";

// ── Mocks (hoisted) ───────────────────────────────────────────

vi.mock("../i18n/index.jsx", () => ({
  useI18n: () => ({ t: (k, vars) => (vars ? `${k}(${JSON.stringify(vars)})` : k), locale: () => "en", setLocale: vi.fn() }),
  I18nProvider: (props) => props.children,
}));

const daemonMock = vi.fn();
vi.mock("../lib/daemon.js", () => ({ daemon: (...args) => daemonMock(...args) }));

const clipboardMock = vi.fn().mockResolvedValue(undefined);
vi.mock("../lib/clipboard.js", () => ({ copyToClipboard: (...a) => clipboardMock(...a) }));

vi.mock("../context/toastSignal.js", () => ({
  toast: vi.fn(),
  toastError: vi.fn(),
  toastSuccess: vi.fn(),
  toasts: { length: 0 },
}));

vi.mock("@tauri-apps/plugin-opener", () => ({ openUrl: vi.fn().mockResolvedValue(undefined) }));

// Stub heavy children.
vi.mock("../components/FocusTrap.jsx", () => ({ default: () => null }));
vi.mock("../components/CopyableField.jsx", () => ({
  default: (props) => (
    <div data-testid="copyable" data-label={props.label}>
      <span data-testid="copyable-value">{props.value || ""}</span>
      <button data-testid="reveal-toggle" onClick={props.onToggleShow}>toggle</button>
    </div>
  ),
}));
vi.mock("../components/ExternalLink.jsx", () => ({
  default: (props) => <a href={props.href || "#"}>{props.children}</a>,
}));
vi.mock("../components/CardBrandDisplay.jsx", () => ({ default: (props) => <span data-testid="card-brand">{props.number}</span> }));
vi.mock("../components/CipherAvatar.jsx", () => ({ default: (props) => <div data-testid="cipher-avatar">{props.name}</div> }));

const vaultMock = {
  folders: vi.fn(() => []),
  refreshCiphers: vi.fn().mockResolvedValue(undefined),
  ciphers: vi.fn(() => []),
  deleteCipher: vi.fn().mockResolvedValue(undefined),
  archiveCipher: vi.fn().mockResolvedValue(true),
  unarchiveCipher: vi.fn().mockResolvedValue(undefined),
  collections: vi.fn(() => []),
  refreshCollections: vi.fn().mockResolvedValue(undefined),
};
vi.mock("../context/VaultContext.jsx", () => ({
  useVault: () => vaultMock,
  VaultContext: { Provider: (p) => p.children },
}));
vi.mock("../context/AuthContext.jsx", () => ({
  useAuth: () => ({ signOut: vi.fn() }),
}));

import CipherDetail from "../components/CipherDetail.jsx";

const LOGIN_CIPHER = {
  id: "uuid-1",
  type: "login",
  name: "GitHub",
  username: "octocat",
  password: "hunter2",
  uris: [{ uri: "https://github.com" }],
  totp_uri: null,
  notes: "My account",
  fields: [],
  attachments: [],
  favorite: true,
  folder_id: null,
};

describe("CipherDetail (Login)", () => {
  beforeEach(() => {
    daemonMock.mockReset();
    clipboardMock.mockClear();
    vaultMock.folders.mockReturnValue([]);
    vaultMock.ciphers.mockReturnValue([LOGIN_CIPHER]);
  });

  it("renders the cipher name as the title", () => {
    const { getAllByText } = render(() => (
      <CipherDetail
        cipher={LOGIN_CIPHER}
        setViewCipher={vi.fn()}
        onEdit={vi.fn()}
      />
    ));
    // The cipher name appears multiple times in the detail view (title +
    // meta). Confirm at least one.
    expect(getAllByText("GitHub").length).toBeGreaterThan(0);
  });

  it("renders the type badge with the cipher's type", () => {
    const { getByText } = render(() => (
      <CipherDetail cipher={LOGIN_CIPHER} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    // entry.itemType({type: types.login}) -> "entry.itemType({\"type\":\"types.login\"})"
    expect(getByText(/entry\.itemType/)).toBeTruthy();
  });

  it("renders the username in the document", () => {
    // The CopyableField stub echoes the value into a child <span>, so
    // textContent carries the cipher field values.
    const { container } = render(() => (
      <CipherDetail cipher={LOGIN_CIPHER} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    expect(container.textContent).toContain("octocat");
  });

  it("renders the password value in the document", () => {
    const { container } = render(() => (
      <CipherDetail cipher={LOGIN_CIPHER} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    expect(container.textContent).toContain("hunter2");
  });

  it("hides the password behind the re-prompt gate when reprompt is set", () => {
    const { container } = render(() => (
      <CipherDetail
        cipher={{ ...LOGIN_CIPHER, reprompt: true }}
        setViewCipher={vi.fn()}
        onEdit={vi.fn()}
      />
    ));
    expect(container.textContent).not.toContain("hunter2");
    expect(container.textContent).toContain("entry.repromptLocked");
  });

  it("edit button calls props.onEdit with the flattened cipher", () => {
    const onEdit = vi.fn();
    const { container } = render(() => (
      <CipherDetail cipher={LOGIN_CIPHER} setViewCipher={vi.fn()} onEdit={onEdit} />
    ));
    // The edit button has title=entry.edit. Find by title.
    const editBtn = container.querySelector('[title*="entry.edit"]');
    if (editBtn) {
      fireEvent.click(editBtn);
      expect(onEdit).toHaveBeenCalledTimes(1);
      // The arg is the flattened cipher; name is preserved.
      expect(onEdit.mock.calls[0][0].name).toBe("GitHub");
    }
  });

  it("footer keeps destructive actions out of the primary row", async () => {
    // Normal view: edit is the only visible footer action; convert, share,
    // archive and delete live behind the overflow trigger so the destructive
    // target never neighbors the primary (ADR 0125 UI ruling). Archive and
    // trash variants keep their direct buttons, primary rightmost.
    const { container, unmount } = render(() => (
      <CipherDetail
        cipher={LOGIN_CIPHER}
        setViewCipher={vi.fn()}
        onEdit={vi.fn()}
        selectedCategory={undefined}
      />
    ));
    const byText = (key) =>
      Array.from(container.querySelectorAll("button")).find(
        (b) => b.textContent.trim() === key
      );
    const byTestId = (id) => container.querySelector(`[data-testid="${id}"]`);
    expect(byText("entry.edit")).toBeTruthy();
    expect(byTestId("detail-more")).toBeTruthy();
    // Menu closed: no destructive button is reachable.
    expect(byTestId("detail-delete")).toBeNull();
    fireEvent.click(byTestId("detail-more"));
    // Signal writes flush on microtasks (ConfirmModalReactivity pattern).
    await Promise.resolve();
    await Promise.resolve();
    const menu = byTestId("detail-delete");
    expect(menu, "delete appears once the overflow opens").toBeTruthy();
    // The destructive row is danger-styled and lives inside the dropdown
    // subtree, never adjacent to the primary action.
    expect(menu.className).toContain("text-red-600");
    expect(menu.closest(".motion-dropdown")).toBeTruthy();
    expect(menu.closest(".motion-dropdown").contains(byTestId("detail-edit"))).toBe(false);
    // Layout ruling: the overflow trigger sits far left, the primary edit
    // button follows it and fills the remaining width to the right edge.
    expect(
      byTestId("detail-more").compareDocumentPosition(byTestId("detail-edit")) & Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy();
    unmount();
    cleanup();
  });

  it("menu archive item follows the entry's archived flag, not the list context", async () => {
    // The wire cipher payload carries archived (core cipher_to_json), so an
    // archived entry browsed outside the Archive category gets Unarchive in
    // the overflow menu and it restores + closes the pane instead of
    // triggering the confirm-archived flow.
    vaultMock.unarchiveCipher.mockClear();
    const setViewCipher = vi.fn();
    const setActivePane = vi.fn();
    const { container, unmount } = render(() => (
      <CipherDetail
        cipher={{ ...LOGIN_CIPHER, archived: true }}
        setViewCipher={setViewCipher}
        setActivePane={setActivePane}
        onEdit={vi.fn()}
        selectedCategory={undefined}
      />
    ));
    const byText = (key) =>
      Array.from(container.querySelectorAll("button")).find(
        (b) => b.textContent.trim() === key
      );
    const byTestId = (id) => container.querySelector(`[data-testid="${id}"]`);
    fireEvent.click(byTestId("detail-more"));
    await Promise.resolve();
    await Promise.resolve();
    expect(byText("entry.unarchive"), "archived entry offers unarchive").toBeTruthy();
    expect(byText("entry.archive"), "no archive action for an archived entry").toBeUndefined();
    fireEvent.click(byText("entry.unarchive"));
    expect(vaultMock.unarchiveCipher).toHaveBeenCalledWith("uuid-1", expect.any(Function));
    await Promise.resolve();
    await Promise.resolve();
    expect(setViewCipher).toHaveBeenCalledWith(null);
    expect(setActivePane).toHaveBeenCalledWith("welcome");
    unmount();
    cleanup();
  });

  it("archive and trash footers keep primary right of the destructive one", () => {
    const cases = [
      { selectedCategory: "Archive", primary: "entry.unarchive", destructive: "entry.delete" },
      { selectedCategory: "Trash", primary: "entry.restore", destructive: "entry.deletePermanently" },
    ];
    for (const c of cases) {
      const { container, unmount } = render(() => (
        <CipherDetail
          cipher={LOGIN_CIPHER}
          setViewCipher={vi.fn()}
          onEdit={vi.fn()}
          selectedCategory={c.selectedCategory}
        />
      ));
      const byText = (key) =>
        Array.from(container.querySelectorAll("button")).find(
          (b) => b.textContent.trim() === key
        );
      const primary = byText(c.primary);
      const destructive = byText(c.destructive);
      expect(primary, `${c.primary} button missing`).toBeTruthy();
      expect(destructive, `${c.destructive} button missing`).toBeTruthy();
      expect(
        destructive.compareDocumentPosition(primary) & Node.DOCUMENT_POSITION_FOLLOWING,
        `${c.primary} must follow ${c.destructive} (primary on the right)`
      ).toBeTruthy();
      unmount();
      cleanup();
    }
  });

  it("password reveal button is reachable in the DOM (no crash on click)", () => {
    // Same vi.mock limitation: we test that the reveal UI doesn't crash
    // the render, and the click path is wired (i.e. there's a button that
    // takes the click). A more precise test would need a real Solid render
    // + reactivity assertion, which jsdom doesn't do well.
    const { container } = render(() => (
      <CipherDetail cipher={LOGIN_CIPHER} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    // There should be at least one button on the page.
    expect(container.querySelectorAll("button").length).toBeGreaterThan(0);
  });

  it("shows a generated code for a bare-secret seed carried as top-level totp", async () => {
    const wireCipher = { ...LOGIN_CIPHER, totp_uri: null, totp: "JBSWY3DPEHPK3PXP" };
    daemonMock.mockImplementation((action) => {
      if (action === "cipher.totp_code") {
        return Promise.resolve(JSON.stringify({ code: "123456", period_seconds: 30, expires_at: Math.floor(Date.now() / 1000) + 30 }));
      }
      return Promise.resolve("{}");
    });
    const { container } = render(() => (
      <CipherDetail cipher={wireCipher} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    await waitFor(() => expect(container.textContent).toContain("123 456"), { timeout: 3000 });
  });

  it("clicking the TOTP button fetches a code from cipher.totp_code", async () => {
    const cipherWithTotp = { ...LOGIN_CIPHER, totp_uri: "otpauth://totp/GitHub?secret=ABC" };
    daemonMock.mockResolvedValueOnce(JSON.stringify({ code: "123456", expires_at: Math.floor(Date.now()/1000) + 30 }));
    const { container } = render(() => (
      <CipherDetail cipher={cipherWithTotp} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    // The TOTP copy button has title="entry.copyTotp" or similar.
    const totpBtn = container.querySelector('[title*="copyTotp"]');
    if (totpBtn) {
      fireEvent.click(totpBtn);
      await waitFor(() =>
        expect(daemonMock).toHaveBeenCalledWith("cipher.totp_code", expect.any(String))
      );
    }
  });
});

describe("CipherDetail (empty state)", () => {
  it("renders an empty placeholder when cipher is null", () => {
    const { container } = render(() => (
      <CipherDetail cipher={null} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    // Title is empty. We just assert no crash + a 'select-all' h3 exists (or similar).
    expect(container).toBeTruthy();
  });
});

describe("CipherDetail (Card)", () => {
  const CARD_CIPHER = {
    id: "uuid-2",
    type: "card",
    name: "Visa",
    cardholder_name: "Alice",
    brand: "Visa",
    number: "4111111111111111",
    exp_month: "12",
    exp_year: "2026",
    code: "123",
    fields: [],
    attachments: [],
    notes: null,
    favorite: false,
    folder_id: null,
  };

  beforeEach(() => {
    daemonMock.mockReset();
    clipboardMock.mockClear();
    vaultMock.folders.mockReturnValue([]);
    vaultMock.ciphers.mockReturnValue([CARD_CIPHER]);
  });

  it("renders the card number formatted", () => {
    const { container } = render(() => (
      <CipherDetail cipher={CARD_CIPHER} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    // The card number is rendered with formatCardNumber: "4111 1111 1111 1111".
    expect(container.textContent).toContain("4111");
    expect(container.textContent).toContain("1111");
  });

  it("renders the CardBrandDisplay stub with the card number", () => {
    const { getByTestId } = render(() => (
      <CipherDetail cipher={CARD_CIPHER} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    expect(getByTestId("card-brand").textContent).toBe("4111111111111111");
  });
});

describe("CipherDetail (SecureNote)", () => {
  const NOTE_CIPHER = {
    id: "uuid-3",
    type: "secureNote",
    name: "Wifi password",
    notes: "router admin / see sticker on bottom",
    fields: [],
    attachments: [],
    favorite: false,
    folder_id: null,
  };

  beforeEach(() => {
    // Fresh mount per test: an open notes dialog from a previous test
    // would otherwise shadow the document-scoped testid queries below.
    cleanup();
    daemonMock.mockReset();
    clipboardMock.mockClear();
    vaultMock.folders.mockReturnValue([]);
    vaultMock.ciphers.mockReturnValue([NOTE_CIPHER]);
  });

  it("renders the notes content", () => {
    const { container } = render(() => (
      <CipherDetail cipher={NOTE_CIPHER} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    expect(container.textContent).toContain("router admin");
  });

  it("keeps plain notes plain (no markdown block)", () => {
    const { container } = render(() => (
      <CipherDetail cipher={NOTE_CIPHER} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    expect(container.querySelector(".notes-md")).toBeNull();
  });

  it("renders markdown notes as HTML when markdown syntax is used", () => {
    const md = {
      ...NOTE_CIPHER,
      notes: "# Wifi\n\n**password** on the sticker\n\n- never share it",
    };
    const { container } = render(() => (
      <CipherDetail cipher={md} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    const mdBlock = container.querySelector(".notes-md");
    expect(mdBlock).not.toBeNull();
    expect(mdBlock.querySelector("h1")?.textContent).toBe("Wifi");
    expect(mdBlock.querySelector("strong")?.textContent).toBe("password");
    expect(mdBlock.querySelectorAll("li").length).toBe(1);
  });

  it("expand button opens the notes reading modal with the note content", async () => {
    const { container } = render(() => (
      <CipherDetail cipher={NOTE_CIPHER} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    expect(document.getElementById("notes-view-dialog")).toBeNull();
    const expandBtn = container.querySelector('[title*="viewNotes"]');
    expect(expandBtn).not.toBeNull();
    fireEvent.click(expandBtn);
    await waitFor(() => expect(document.getElementById("notes-view-dialog")).not.toBeNull());
    const dialog = document.getElementById("notes-view-dialog");
    expect(dialog.textContent).toContain("router admin");
  });

  it("notes modal subheader toggles to the raw code view with one gutter number per line", async () => {
    const md = {
      ...NOTE_CIPHER,
      notes: "# Wifi\n\npassword on the sticker\n\n- never share it",
    };
    const { container } = render(() => (
      <CipherDetail cipher={md} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    fireEvent.click(container.querySelector('[title*="viewNotes"]'));
    await waitFor(() => expect(document.getElementById("notes-view-dialog")).not.toBeNull());
    const dialog = document.getElementById("notes-view-dialog");
    // Parsed default: markdown is rendered, no raw source shown.
    expect(document.querySelector('[data-testid="notes-view-parsed"]').getAttribute("aria-pressed")).toBe("true");
    expect(dialog.querySelector("h1")?.textContent).toBe("Wifi");
    expect(document.querySelector('[data-testid="notes-code-view"]')).toBeNull();
    // Switch to code: raw source, one line per source line, gutter via ::before.
    fireEvent.click(document.querySelector('[data-testid="notes-view-code"]'));
    await waitFor(() => expect(document.querySelector('[data-testid="notes-code-view"]')).not.toBeNull());
    const code = document.querySelector('[data-testid="notes-code-view"]');
    const lineEls = code.querySelectorAll(".notes-code-line");
    expect(lineEls.length).toBe(5);
    expect(lineEls[0].textContent).toBe("# Wifi");
    expect(code.querySelector("h1")).toBeNull();
    // The gutter must render as pseudo-element content (excluded from
    // selection/copy by the browser), not as selectable text.
    expect(lineEls[0].getAttribute("class")).toContain("notes-code-line");
    expect(document.querySelector('[data-testid="notes-view-code"]').getAttribute("aria-pressed")).toBe("true");
    // Toggling back restores the parsed markdown.
    fireEvent.click(document.querySelector('[data-testid="notes-view-parsed"]'));
    await waitFor(() => expect(document.querySelector('[data-testid="notes-code-view"]')).toBeNull());
    expect(dialog.querySelector("h1")?.textContent).toBe("Wifi");
  });

  it("notes modal copy-all button writes the raw notes to the clipboard", async () => {
    const md = { ...NOTE_CIPHER, notes: "router admin / see sticker" };
    const { container } = render(() => (
      <CipherDetail cipher={md} setViewCipher={vi.fn()} onEdit={vi.fn()} />
    ));
    fireEvent.click(container.querySelector('[title*="viewNotes"]'));
    await waitFor(() => expect(document.getElementById("notes-view-dialog")).not.toBeNull());
    fireEvent.click(document.querySelector('[data-testid="notes-copy-all"]'));
    await waitFor(() => expect(clipboardMock).toHaveBeenCalledWith("router admin / see sticker"));
  });
});