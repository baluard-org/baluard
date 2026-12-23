import { createSignal, createMemo, createEffect, onSettled, Show, For, Switch, Match } from "solid-js";
import { Transition } from "../lib/transition";
import SyncButton from "./SyncButton.jsx";
import { useAuth } from "../context/AuthContext.jsx";
import { useVault } from "../context/VaultContext.jsx";
import { toastError } from "../context/toastSignal.js";
import { useI18n } from "../i18n/index.jsx";
import BridgeUnlockBanner from "./BridgeUnlockBanner.jsx";
import StandaloneApprovalsCard from "./StandaloneApprovalsCard.jsx";
import { daemon } from "../lib/daemon.js";
import { buildFolderCreatePayload, buildAttachUploadPayload, buildAttachDeletePayload } from "../lib/payload.js";
import { categoriesCollapsed as readCategoriesCollapsed, setCategoriesCollapsed, visibleCategories } from "../lib/categories.js";
import { selectSource, filterByCategory, filterByFolder, filterByTag, filterByCollection, cipherCollectionId, searchCiphers, NO_FOLDER } from "../lib/filters.js";
import { sanitizeError } from "../lib/utils.js";
import { EMPTY_CIPHER } from "../context/VaultContext.jsx";
import AskAccessModal from "./AskAccessModal.jsx";
import OpenSharedModal from "./OpenSharedModal.jsx";
import { IconGrid, IconHeart, IconLock, IconCard, IconIdentity, IconNote, IconKey, IconBank, IconLicense, IconPassport, IconArchive, IconTrash, IconFingerprint, IconPlus, IconX, IconSearch, IconFolder, IconCog, IconShield, IconChevronDown, IconPassword, IconInbox, IconSwitch, IconBaluardLogo, IconUsers, IconClock } from "./Icon.jsx";
import ConflictBanner from "./ConflictBanner.jsx";
import LegacyBanner from "./LegacyBanner.jsx";
import RemovalBanner from "./RemovalBanner.jsx";
import CipherRow from "./CipherRow.jsx";
import CipherDetail from "./CipherDetail.jsx";
import AddEditCipherForm from "./AddEditCipherForm.jsx";
import ConfirmModal from "./ConfirmModal.jsx";
import DeleteConfirmModal from "./DeleteConfirmModal.jsx";
import ArchiveConfirmModal from "./ArchiveConfirmModal.jsx";
import GeneratorModal from "./GeneratorModal.jsx";
import RepromptModal from "./RepromptModal.jsx";
import SettingsModal from "./SettingsModal.jsx";
import CommandPalette from "./CommandPalette.jsx";
import { FolderTree } from "./FolderTree.jsx";
import VaultSwitcher from "./VaultSwitcher.jsx";
import SwitchUnlockModal from "./SwitchUnlockModal.jsx";
import { useVaultSwitcher } from "../context/VaultSwitcherContext.jsx";

export default function VaultView() {
  const auth = useAuth();
  const vault = useVault();
  const switcher = useVaultSwitcher();
  const { t } = useI18n();
  const isMac = typeof navigator !== "undefined" && navigator.userAgent.includes("Mac");
  const paletteShortcut = isMac ? "⌘K" : "Ctrl+K";

  // Local state (was global signals)
  const [viewCipher, setViewCipher] = createSignal(null);
  const [newCipher, setNewCipher] = createSignal({ ...EMPTY_CIPHER });
  const [showDeleteConfirm, setShowDeleteConfirm] = createSignal(false);
  const [showArchiveConfirm, setShowArchiveConfirm] = createSignal(false);
  const [showGenerator, setShowGenerator] = createSignal(false);
  const [showAddMenu, setShowAddMenu] = createSignal(false);
  const [showEmptyTrashConfirm, setShowEmptyTrashConfirm] = createSignal(false);
  const [showNewFolder, setShowNewFolder] = createSignal(false);
  // S3-7c / 4.8: the ask-for-access dialog (member side).
  const [showAskAccess, setShowAskAccess] = createSignal(false);
  const [showOpenShared, setShowOpenShared] = createSignal(false);
  const [deleteTagName, setDeleteTagName] = createSignal(null);
  // Phase 6: vault picked from the switcher that needs unlocking. When set,
  // SwitchUnlockModal renders over the current view. Cleared on success/cancel.
  const [switchUnlockTarget, setSwitchUnlockTarget] = createSignal(null);

  // Init: load ciphers on first mount
  onSettled(() => {
    void vault.refreshCiphers(t);
  });

  // baluard:// deep links: App validated the target and dispatches here once
  // unlocked. Switching vaults first is safe: the slug-change effect resets
  // navigation synchronously during switchTo, before this continuation runs.
  async function onDeepLinkEntry(e) {
    const slug = e.detail?.slug;
    const id = e.detail?.id;
    if (!slug || !id) return;
    try {
      const pool = () => [...(vault.ciphers() || []), ...(vault.otherVaultCiphers() || [])];
      let c = pool().find((x) => x.id === id && (x._vault?.slug || switcher.activeSlug()) === slug);
      if (!c && slug !== switcher.activeSlug()) {
        await switcher.switchTo(slug);
        await vault.refreshCiphers(t);
        c = pool().find((x) => x.id === id);
      }
      if (c) {
        setViewCipher(c);
        vault.setActivePane("detail");
      }
    } catch {
      // Dead target (vault detached, entry gone): nothing to show.
    }
  }
  onSettled(() => {
    const handler = (e) => void onDeepLinkEntry(e);
    window.addEventListener("baluard:open-entry", handler);
    return () => window.removeEventListener("baluard:open-entry", handler);
  });

  // baluard://new/... lands here once unlocked: prefill the add form on the
  // currently active vault (the extension's active vault is the daemon-wide
  // active one, and switching to a locked sibling vault would drop the user
  // into an unlock modal between the prefill and the form).
  onSettled(() => {
    const handler = (e) => {
      const { uri, name } = e.detail || {};
      if (!uri) return;
      // A deep link must not destroy unsaved input: skip while a form pane
      // is open and say so, or the click reads as a broken button.
      const pane = vault.activePane();
      if (pane === "add" || pane === "edit") {
        toastError(t("entry.linkFormBusy"));
        return;
      }
      setNewCipher({
        ...EMPTY_CIPHER,
        name: name || "",
        uris: [{ uri, match_strategy: null }],
      });
      vault.setActivePane("add");
    };
    window.addEventListener("baluard:new-entry", handler);
    return () => window.removeEventListener("baluard:new-entry", handler);
  });

  const [switching, setSwitching] = createSignal(false);
  let lastSwitchSlug = switcher.activeSlug();
  createEffect(
    () => switcher.activeSlug(),
    (slug) => {
      if (!slug || slug === lastSwitchSlug) return;
      const prevSlug = lastSwitchSlug;
      lastSwitchSlug = slug;
      // Initial activeSlug hydration (null -> slug): VaultView loads on mount.
      if (!prevSlug) return;
      setViewCipher(null);
      setNewCipher({ ...EMPTY_CIPHER });
      vault.resetNavigation();
      // Reload in case activeSlug caught up from a stale pre-unlock value.
      void vault.refreshCiphers(t);

      // Trigger vault switching transition animation
      setSwitching(true);
      const timer = setTimeout(() => setSwitching(false), 200);
      return () => clearTimeout(timer);
    },
  );

  // Close add menu on outside click
  let addMenuRef;
  onSettled(() => {
    const handler = (e) => {
      if (addMenuRef && !addMenuRef.contains(e.target)) setShowAddMenu(false);
    };
    document.addEventListener("click", handler);
    return () => document.removeEventListener("click", handler);
  });

  // Native macOS menu items: Cmd+, and Sync Vault
  onSettled(() => {
    const unlisteners = [];
    let disposed = false;
    import("@tauri-apps/api/event").then(({ listen }) => {
      if (disposed) return;
      listen("menu:open-settings", () => {
        vault.setShowSettingsModal(true);
      }).then((fn) => {
        if (disposed) fn();
        else unlisteners.push(fn);
      });
      listen("menu:sync-vault", () => {
        window.dispatchEvent(new CustomEvent("baluard:sync-vault"));
      }).then((fn) => {
        if (disposed) fn();
        else unlisteners.push(fn);
      });
    }).catch(() => {});
    return () => {
      disposed = true;
      unlisteners.forEach((fn) => fn());
    };
  });

  // Categories
  const [isCategoriesCollapsed, setIsCategoriesCollapsed] = createSignal(readCategoriesCollapsed());
  function toggleCategories() {
    const collapsed = !isCategoriesCollapsed();
    setIsCategoriesCollapsed(collapsed);
    setCategoriesCollapsed(collapsed);
  }

  const categories = [
    { id: "allItems", name: "All items", icon: <IconGrid class="w-4 h-4 shrink-0" /> },
    { id: "favorites", name: "Favorites", icon: <IconHeart class="w-4 h-4 shrink-0" /> },
    { id: "login", name: "Login", icon: <IconLock class="w-4 h-4 shrink-0" /> },
    { id: "passkeys", name: "Passkeys", icon: <IconFingerprint class="w-4 h-4 shrink-0" /> },
    { id: "totp", name: "TOTP", icon: <IconClock class="w-4 h-4 shrink-0" /> },
    { id: "card", name: "Card", icon: <IconCard class="w-4 h-4 shrink-0" /> },
    { id: "identity", name: "Identity", icon: <IconIdentity class="w-4 h-4 shrink-0" /> },
    { id: "secureNote", name: "Secure note", icon: <IconNote class="w-4 h-4 shrink-0" /> },
    { id: "sshKey", name: "SSH key", icon: <IconKey class="w-4 h-4 shrink-0" /> },
    { id: "signingKey", name: "Signing key", icon: <IconLicense class="w-4 h-4 shrink-0" /> },
    { id: "bankAccount", name: "Bank account", icon: <IconBank class="w-4 h-4 shrink-0" /> },
    { id: "driversLicense", name: "Driver license", icon: <IconLicense class="w-4 h-4 shrink-0" /> },
    { id: "passport", name: "Passport & ID", icon: <IconPassport class="w-4 h-4 shrink-0" /> },
    { id: "archive", name: "Archive", icon: <IconArchive class="w-4 h-4 shrink-0" /> },
    { id: "trash", name: "Trash", icon: <IconTrash class="w-4 h-4 shrink-0" /> },
  ];

  const categoryCount = (catName) => {
    const cat = catName;
    const source = selectSource(cat, vault.ciphers(), vault.trashCiphers(), vault.archivedCiphers());
    const list = (cat !== "Trash" && cat !== "Archive") ? [...source, ...vault.otherVaultCiphers()] : source;
    return filterByCategory(list, cat).length;
  };

  // Client-side filtering & search (composed from lib/filters.js)
  const filteredCiphers = createMemo(() => {
    const cat = vault.selectedCategory();
    let list = selectSource(cat, vault.ciphers(), vault.trashCiphers(), vault.archivedCiphers());
    // S2-5 merged view: entries from other open vaults join every
    // non-trash/non-archive source (folder/tag filters naturally exclude
    // foreign entries whose folder/tag ids belong to another vault).
    if (cat !== "Trash" && cat !== "Archive") {
      list = [...list, ...vault.otherVaultCiphers()];
    }
    list = filterByCategory(list, cat);
    list = filterByCollection(list, vault.selectedCollection());
    if (vault.selectedFolder() === NO_FOLDER) {
      // Foreign merged-view rows carry no folder of their own, so the
      // folder-less match would surface other vaults' entries here even
      // though real-folder filters never surface foreign rows at all.
      list = list.filter(c => !c._vault);
    }
    list = filterByFolder(list, vault.folders(), vault.selectedFolder());
    list = filterByTag(list, vault.selectedTag());
    list = searchCiphers(list, vault.searchQuery());
    return list;
  });

  // List pagination: a vault with thousands of entries must not pay the
  // full DOM cost at startup. First paint renders 500 rows; each scroll
  // past 85% depth appends 100 more until the filtered list is exhausted.
  // Any filter that reshapes the list resets the window and the scroll,
  // otherwise a stale window strands the viewport past the rendered rows.
  const LIST_INITIAL_COUNT = 500;
  const LIST_PAGE_SIZE = 100;
  const [visibleCount, setVisibleCount] = createSignal(LIST_INITIAL_COUNT);
  const visibleCiphers = createMemo(() => filteredCiphers().slice(0, visibleCount()));
  let listScrollRef;
  createEffect(
    () =>
      `${vault.selectedCategory()}|${vault.selectedFolder() || ""}|${vault.selectedTag() || ""}|${vault.selectedCollection() || ""}|${vault.searchQuery()}|${switcher.activeSlug()}`,
    () => {
      setVisibleCount(LIST_INITIAL_COUNT);
      if (listScrollRef) listScrollRef.scrollTop = 0;
    },
  );
  function onListScroll(e) {
    const el = e.currentTarget;
    if (el.scrollTop + el.clientHeight < el.scrollHeight * 0.85) return;
    // No clamp to the list length: the window may only grow, and slice
    // bounds the render. Clamping at exhaustion would pin the window to
    // the current list and hide rows added by later syncs (no scroll
    // event fires to earn them back at the bottom).
    setVisibleCount((c) => c + LIST_PAGE_SIZE);
  }

  // Server-derived admin marker (vault.is_admin_device): true = this
  // device manages the space; members see the ask-for-access entry
  // instead of management controls. null = unknown, hide both.

  const noFolderCount = createMemo(() => {
    const all = [
      ...(vault.ciphers() || []),
      ...(vault.archivedCiphers() || []),
      ...(vault.trashCiphers() || []),
    ];
    return all.filter(c => !(c.folder_id || c._meta?.folder_id)).length;
  });

  function startAdd(type = "login") {
    setNewCipher({
      ...EMPTY_CIPHER,
      cipherType: type,
      folder_id: vault.selectedFolder() === NO_FOLDER ? null : vault.selectedFolder(),
      collection_id: vault.selectedCollection() || null,
    });
    vault.setActivePane("add");
    setShowAddMenu(false);
  }

  async function applyAttachmentChanges(cipherId, changes) {
    const removed = changes?.removedAttachmentIds || [];
    const pending = changes?.pendingAttachments || [];
    if (!removed.length && !pending.length) return false;
    let changed = false;
    for (const attachId of removed) {
      try {
        await daemon("vault.attach_delete", JSON.stringify(buildAttachDeletePayload(cipherId, attachId)));
        changed = true;
      } catch (e) {
        toastError(`${t("entry.attachmentDeleteFailed")}: ${sanitizeError(e, t)}`);
      }
    }
    for (const attach of pending) {
      try {
        await daemon("vault.attach_upload", JSON.stringify(buildAttachUploadPayload(cipherId, attach.filename, attach.data_base64)));
        changed = true;
      } catch (e) {
        toastError(`${t("entry.attachmentUploadFailed")}: ${sanitizeError(e, t)}`);
      }
    }
    if (changed) await vault.refreshCiphers(t);
    return changed;
  }

  return (
    <div class="flex h-full overflow-hidden" data-testid="vault-view">
      <DeleteConfirmModal
        viewCipher={viewCipher()}
        showDeleteConfirm={showDeleteConfirm()}
        setShowDeleteConfirm={setShowDeleteConfirm}
        selectedCategory={vault.selectedCategory()}
        onDelete={async (id) => {
          const ok = await vault.deleteCipher(id, t);
          if (ok) { setViewCipher(null); }
        }}
      />
      <ArchiveConfirmModal
        show={showArchiveConfirm()}
        setShow={setShowArchiveConfirm}
        onConfirm={async () => {
          const ok = await vault.archiveCipher(viewCipher()?.id, t);
          if (ok) { setViewCipher(null); }
        }}
      />
      <ConfirmModal
        show={!!deleteTagName()}
        idPrefix="delete-tag"
        title={t("entry.deleteTagTitle")}
        body={t("entry.deleteTagConfirm", { tag: deleteTagName() })}
        confirmLabel={t("entry.delete")}
        confirmClass="bg-red-950/40 text-red-400 border border-red-900/30 hover:bg-red-950/60"
        onConfirm={async () => {
          const name = deleteTagName();
          setDeleteTagName(null);
          await vault.deleteTag(name, t);
        }}
        onClose={() => setDeleteTagName(null)}
      />
      <ConfirmModal
        show={showEmptyTrashConfirm()}
        idPrefix="empty-trash"
        overlayClass="z-[100]"
        title={t("vault.emptyTrash")}
        body={t("vault.emptyTrashConfirm")}
        confirmLabel={t("vault.emptyTrash")}
        confirmClass="bg-red-950/40 text-red-400 border border-red-900/30 hover:bg-red-950/60"
        onConfirm={async () => {
          try {
            await daemon("vault.trash.purge", "0");
            await vault.refreshCiphers(t);
          } catch (e) { toastError(sanitizeError(e, t)); }
        }}
        onClose={() => setShowEmptyTrashConfirm(false)}
      />
      <AskAccessModal show={showAskAccess()} setShow={setShowAskAccess} />
      <Show when={showOpenShared()}>
        <OpenSharedModal onClose={() => setShowOpenShared(false)} onImported={() => void vault.refreshCiphers()} />
      </Show>
      <GeneratorModal showGenerator={showGenerator()} setShowGenerator={setShowGenerator} />
      <RepromptModal />
      <SettingsModal />
      <CommandPalette
        onSelectEntry={(c) => {
          const pane = vault.activePane();
          if (pane === "add" || pane === "edit") {
            toastError(t("entry.linkFormBusy"));
            return false;
          }
          setViewCipher(c);
          vault.setActivePane("detail");
          return true;
        }}
      />

      {/* Column 1: Left Navigation Sidebar */}
      <div class="vault__sidebar w-[260px] bg-[var(--color-sidebar)] border-r border-[var(--color-border)] flex flex-col shrink-0 select-none h-full relative">
        {/* Unified Sidebar Header */}
        <div class="p-5 border-b border-[var(--color-border)] space-y-4">
          {/* Brand Row & Quick Actions */}
          <div class="flex items-center justify-between">
            <div class="flex items-center gap-2">
              <div class="w-6 h-6 flex items-center justify-center">
                <IconBaluardLogo class="w-6 h-6 object-contain -mt-[4px] logo-shadow" />
              </div>
              <span class="text-3xl font-extrabold tracking-tight text-[var(--color-text)] font-logo">{t("app.name")}</span>
            </div>
            
            {/* Quick Actions (Settings & Lock) */}
            <div class="flex items-center gap-1.5">
              <button
                onClick={() => vault.setShowSettingsModal(true)}
                title={t("settings.openSettings")}
                data-testid="settings-open"
                class="p-2 rounded-xl border border-[var(--color-border)] hover:border-[var(--color-primary)] text-[var(--color-muted)] hover:text-[var(--color-text)] transition-all cursor-pointer bg-[var(--color-card)]"
              >
                <IconCog class="w-4 h-4" />
              </button>
              <button
                onClick={() => auth.lock(t)}
                title={t("vault.lock")}
                class="p-2 rounded-xl border border-[var(--color-border)] hover:border-red-900/50 hover:bg-red-950/20 text-[var(--color-muted)] hover:text-red-400 transition-all cursor-pointer bg-[var(--color-card)]"
              >
                <IconLock class="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Browser unlock request (G24 §4.7 v2) */}
          <BridgeUnlockBanner onUnlock={(row) => {
            setSwitchUnlockTarget({ slug: row.slug, display_name: row.display_name });
          }} />

          {/* Standalone ephemeral access approvals (ADR 0119) */}
          <StandaloneApprovalsCard />

          {/* Active Vault Switcher Card */}
          <VaultSwitcher onLockedTarget={(row) => {
            setSwitchUnlockTarget({ slug: row.slug, display_name: row.display_name });
          }}>
            <div class="w-full flex items-center justify-between p-2.5 rounded-xl border border-[var(--color-border)] hover:border-[var(--color-primary)] bg-[var(--color-card)]/50 hover:bg-[var(--color-card)] transition-all cursor-pointer">
              <div class="flex items-center gap-3 min-w-0">
                <div class="relative shrink-0">
                  <Show when={vault.avatarB64()} fallback={
                    <div class="w-9 h-9 rounded-full bg-gradient-to-tr from-[var(--color-accent)] to-[var(--color-primary)] flex items-center justify-center text-[var(--color-sidebar)] font-extrabold text-xs shadow-md">
                      {(vault.displayName() || "?").slice(0, 2).toUpperCase()}
                    </div>
                  }>
                    <img
                      src={`data:image/${vault.avatarExt() === "jpg" ? "jpeg" : vault.avatarExt()};base64,${vault.avatarB64()}`}
                      alt=""
                      class="w-9 h-9 rounded-full object-cover shadow-md"
                    />
                  </Show>
                  <Show when={switcher.vaults().length > 1}>
                    <span class="absolute -bottom-1 -right-1 flex h-4.5 w-4.5 items-center justify-center rounded-full bg-[var(--color-primary)] text-[var(--color-primary-text)] shadow-md border border-[var(--color-sidebar)]">
                      <IconSwitch class="w-2.5 h-2.5" />
                    </span>
                  </Show>
                </div>
                <div class="min-w-0 text-left">
                  <div class="text-xs font-bold text-[var(--color-text)] truncate leading-none">{vault.displayName() || t("settings.profile")}</div>
                  <div class="text-[9px] text-[var(--color-muted)] truncate mt-1">{vault.profileSubtitle() || ""}</div>
                </div>
              </div>
              <IconChevronDown class="w-3.5 h-3.5 text-[var(--color-muted)] shrink-0 ml-2" />
            </div>
          </VaultSwitcher>
        </div>

        {/* Navigation Scroll Area */}
        <div class={`motion-vault-switch p-3 space-y-4 overflow-y-auto flex-1 min-h-0 ${switching() ? "opacity-40 scale-[0.99] filter blur-[0.5px]" : "opacity-100 scale-100 filter-none"}`}>
          {/* Categories */}
          <div>
            <div class="px-3 py-1.5 text-[10px] font-extrabold uppercase tracking-wider text-[var(--color-muted)] flex items-center justify-between">
              <span>{t("vault.categoriesTitle")}</span>
              <button
                type="button"
                aria-label={t(isCategoriesCollapsed() ? "vault.expandCategories" : "vault.collapseCategories")}
                aria-expanded={String(!isCategoriesCollapsed())}
                aria-controls="categories-navigation"
                title={t(isCategoriesCollapsed() ? "vault.expandCategories" : "vault.collapseCategories")}
                onClick={toggleCategories}
                class="p-1.5 rounded-lg text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-card)] transition-colors cursor-pointer flex items-center justify-center"
              >
                <IconChevronDown class={`w-3.5 h-3.5 transition-transform duration-[var(--motion-duration-fast)] ${isCategoriesCollapsed() ? "-rotate-90" : ""}`} />
              </button>
            </div>
            <div id="categories-navigation" class="space-y-0.5 mt-1">
              <For each={visibleCategories(categories, isCategoriesCollapsed())}>
                {(cat) => (
                  <button
                    data-testid={"category-" + cat.id}
                    onClick={() => { vault.setSelectedCategory(cat.name); vault.setSelectedFolder(null); vault.setSelectedTag(null); vault.setSelectedCollection(null); }}
                    class={`w-full px-3.5 py-2.5 rounded-xl text-xs font-bold transition-all flex items-center justify-between text-left cursor-pointer ${
                      vault.selectedCategory() === cat.name
                        ? "bg-[var(--color-card)] border border-[var(--color-border)] text-[var(--color-text)] shadow-sm"
                        : "text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-slate-800/10"
                    }`}
                  >
                    <div class="flex items-center gap-3">
                      {cat.icon}
                      <span>{t("categories." + cat.id)}</span>
                    </div>
                    <span class="text-[10px] bg-[var(--color-sidebar)] border border-[var(--color-border)] px-1.5 py-0.5 rounded-md font-mono text-[var(--color-muted)]">
                      {categoryCount(cat.name)}
                    </span>
                  </button>
                )}
              </For>
            </div>
          </div>

          {/* Folders */}
          <div class="mt-3 pt-3 border-t border-[var(--color-border)]">
            <div class="px-3 py-1.5 text-[10px] font-extrabold uppercase tracking-wider text-[var(--color-muted)] flex items-center justify-between">
              <span>{t("vault.foldersTitle")}</span>
              <button
                data-testid="new-folder"
                onClick={() => setShowNewFolder(!showNewFolder())}
                class="p-1 rounded-md border border-[var(--color-border)] bg-[var(--color-card)] text-[var(--color-primary-strong)] hover:text-[var(--color-primary-strong)] hover:bg-[var(--color-sidebar)] transition-all cursor-pointer flex items-center justify-center"
                title={t("vault.newFolder")}
              >
                <IconPlus class="w-3 h-3" />
              </button>
            </div>
            <div class="space-y-0.5 mt-1">
              <Show when={showNewFolder()}>
                <div class="flex items-center gap-1 py-1.5 rounded-xl" style={{ "padding-left": "14px", "padding-right": "6px" }}>
                  <IconFolder class="w-3.5 h-3.5 shrink-0 text-[var(--color-primary-strong)] opacity-50" />
                  <input
                    data-testid="new-folder-input"
                    class="flex-1 min-w-0 bg-transparent border-b border-[var(--color-primary)] text-xs text-[var(--color-text)] outline-none placeholder:text-[var(--color-muted)] pb-px"
                    placeholder={t("vault.folderNamePlaceholder")}
                    autofocus
                    onKeyDown={async (e) => {
                      if (e.key === "Enter") {
                        const name = e.target.value.trim();
                        if (!name) return;
                        try {
                          await daemon("folder.create", JSON.stringify(buildFolderCreatePayload(name)));
                          await vault.refreshCiphers(t);
                        } catch (err) { toastError(sanitizeError(err, t)); }
                        setShowNewFolder(false);
                      } else if (e.key === "Escape") {
                        setShowNewFolder(false);
                      }
                    }}
                    onBlur={() => setShowNewFolder(false)}
                  />
                </div>
              </Show>
              <Show when={vault.folders() && vault.folders().length > 0}>
                <FolderTree folders={vault.folders() || []} selectedFolder={vault.selectedFolder} setSelectedFolder={vault.setSelectedFolder} />
              </Show>
              <button
                onClick={() => vault.setSelectedFolder(NO_FOLDER)}
                class={`w-full flex items-center gap-1 py-1.5 rounded-xl text-xs font-bold text-left cursor-pointer transition-colors min-h-[30px] border ${vault.selectedFolder() === NO_FOLDER ? "bg-[var(--color-card)] border-[var(--color-border)] text-[var(--color-text)] shadow-sm" : "border-transparent text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-slate-800/10"}`}
                style={{ "padding-left": "14px", "padding-right": "14px" }}
              >
                <IconFolder filled={vault.selectedFolder() === NO_FOLDER} class={`w-3.5 h-3.5 shrink-0 transition-colors ${vault.selectedFolder() === NO_FOLDER ? "text-[var(--color-primary-strong)]" : ""}`} />
                <span class="truncate">{t("entry.noFolder")}</span>
                <span class="ml-auto h-[18px] inline-flex items-center text-[10px] leading-none bg-[var(--color-sidebar)] border border-[var(--color-border)] px-1.5 rounded-md font-mono text-[var(--color-muted)] shrink-0">
                  {noFolderCount()}
                </span>
              </button>
              <Show when={vault.tags() && vault.tags().length > 0}>
                <div class="mt-3 pt-3 border-t border-[var(--color-border)]">
                  <div class="flex items-center justify-between mb-2" style={{ "padding-left": "14px", "padding-right": "14px" }}>
                    <h3 class="text-[10px] font-extrabold uppercase tracking-wider text-[var(--color-muted)]">{t("entry.tagsHeader")}</h3>
                    <Show when={vault.selectedTag()}>
                      <button
                        onClick={() => vault.setSelectedTag(null)}
                        class="px-2 py-0.5 text-[9px] font-bold normal-case border border-[var(--color-border)] bg-[var(--color-card)] rounded-md text-[var(--color-primary-strong)] hover:text-[var(--color-primary-strong)] hover:bg-[var(--color-sidebar)] transition-all cursor-pointer"
                      >
                        {t("entry.clearTagFilter")}
                      </button>
                    </Show>
                  </div>
                  <div class="flex flex-wrap gap-1" style={{ "padding-left": "6px", "padding-right": "6px" }}>
                    <For each={vault.tags() || []}>
                      {tag => (
                        <div class="group relative">
                          <button
                            data-testid="tag-pill"
                            onClick={() => { vault.setSelectedTag(vault.selectedTag() === tag ? null : tag); }}
                            class={`px-2 py-1 rounded-full text-xs font-semibold cursor-pointer transition-colors ${vault.selectedTag() === tag ? "bg-[var(--color-primary)] text-[var(--color-primary-text)]" : "bg-[var(--color-sidebar)] text-[var(--color-muted)] border border-[var(--color-border)] hover:text-[var(--color-text)]"}`}
                          >
                            {tag}
                          </button>
                          <button
                            data-testid="tag-delete"
                            onClick={(e) => { e.stopPropagation(); setDeleteTagName(tag); }}
                            class="absolute -top-1.5 -right-1.5 w-4 h-4 rounded-full bg-[var(--color-card)] border border-[var(--color-border)] text-[var(--color-muted)] hover:text-red-400 hover:border-red-400 flex items-center justify-center text-[9px] leading-none opacity-0 group-hover:opacity-100 transition-opacity cursor-pointer"
                            title={t("entry.delete")}
                          >×</button>
                        </div>
                      )}
                    </For>
                  </div>
                </div>
              </Show>
              <Show when={vault.collections() && vault.collections().length > 0}>
                <div class="mt-3 pt-3 border-t border-[var(--color-border)]">
                  <div class="flex items-center justify-between mb-2" style={{ "padding-left": "14px", "padding-right": "14px" }}>
                    <h3 class="text-[10px] font-extrabold uppercase tracking-wider text-[var(--color-muted)]">{t("shared.header")}</h3>
                    <Show when={vault.selectedCollection()}>
                      <button
                        onClick={() => vault.setSelectedCollection(null)}
                        class="px-2 py-0.5 text-[9px] font-bold normal-case border border-[var(--color-border)] bg-[var(--color-card)] rounded-md text-[var(--color-primary-strong)] hover:text-[var(--color-primary-strong)] hover:bg-[var(--color-sidebar)] transition-all cursor-pointer"
                      >
                        {t("shared.clearCollectionFilter")}
                      </button>
                    </Show>
                  </div>
                  <For each={vault.collections() || []}>
                    {col => (
                      <button
                        onClick={() => vault.setSelectedCollection(vault.selectedCollection() === col.id ? null : col.id)}
                        class={`w-full flex items-center gap-1 py-1.5 rounded-xl text-xs font-bold cursor-pointer min-h-[30px] ${vault.selectedCollection() === col.id ? "bg-[var(--color-sidebar)] text-[var(--color-text)]" : "text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-slate-800/10"}`}
                        style={{ "padding-left": "14px", "padding-right": "6px" }}
                      >
                        <IconUsers class="w-3.5 h-3.5 shrink-0" />
                        <span class="truncate">{col.name}</span>
                        <span class="ml-auto text-[10px] font-mono text-[var(--color-muted)]">{vault.ciphers().filter(c => cipherCollectionId(c) === col.id).length}</span>
                      </button>
                    )}
                  </For>
                  <Show when={vault.isAdmin() === false}>
                    <button
                      onClick={() => setShowAskAccess(true)}
                      class="w-full flex items-center gap-1 py-1.5 rounded-xl text-xs font-bold text-[var(--color-primary-strong)] hover:text-[var(--color-primary-strong)] hover:bg-slate-800/10 cursor-pointer min-h-[30px]"
                      style={{ "padding-left": "14px", "padding-right": "6px" }}
                    >
                      <IconPlus class="w-3.5 h-3.5 shrink-0" />
                      <span>{t("shared.askForAccess")}</span>
                    </button>
                  </Show>
                </div>
              </Show>
            </div>
          </div>
        </div>
      </div>

      {/* Column 2: Vault Items List Pane */}
      <div class={`vault__list motion-vault-switch w-[360px] bg-[var(--color-list)] border-r border-[var(--color-border)] flex flex-col justify-between shrink-0 select-none ${switching() ? "opacity-40 scale-[0.99] filter blur-[0.5px]" : "opacity-100 scale-100 filter-none"}`}>
        <ConflictBanner />
        <LegacyBanner />
        <RemovalBanner />
        <div class="flex-1 flex flex-col min-h-0">

          {/* Header Action Bar */}
          <div class="px-6 py-4 flex items-center justify-between gap-4 shrink-0">
            <div>
              <h2 class="text-xl font-bold tracking-tight text-[var(--color-text)]">
                {t("categories." + (categories.find(c => c.name === vault.selectedCategory())?.id || "allItems"))}
              </h2>
              <div class="text-xs text-[var(--color-muted)] mt-0.5">
                {t("vault.entryCount", { count: filteredCiphers().length })}
              </div>
            </div>

            <div class="flex items-center gap-2">
            <SyncButton />
            <Show when={vault.selectedCategory() !== "Trash"}>
              <button
                data-testid="generator-open"
                onClick={() => setShowGenerator(true)}
                class="p-2 rounded-xl bg-[var(--color-sidebar)] hover:bg-[var(--color-card)] border border-[var(--color-border)] text-[var(--color-muted)] hover:text-[var(--color-text)] text-sm transition-all cursor-pointer"
                title={t("generator.title")}
              >
                <IconPassword class="w-4 h-4" />
              </button>
            </Show>
            <Show when={vault.selectedCategory() === "Trash"} fallback={
              <div class="relative" ref={addMenuRef}>
                <button
                  data-testid="new-entry"
                  onClick={(e) => { e.stopPropagation(); setShowAddMenu(!showAddMenu()); }}
                  class="px-4 py-2 rounded-xl bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] text-[var(--color-primary-text)] text-xs font-bold transition-all shadow-md active:scale-[0.98] cursor-pointer flex items-center gap-1"
                >
                  {t("vault.newButton")}
                  <IconChevronDown class={`w-3 h-3 transition-transform ${showAddMenu() ? "rotate-180" : ""}`} />
                </button>
                <Show when={showAddMenu()}>
                <div class="motion-dropdown motion-dropdown-right absolute right-0 top-full mt-1.5 bg-[var(--color-card)] border border-[var(--color-border)] rounded-xl shadow-2xl py-1.5 w-56 z-50 whitespace-nowrap overflow-hidden">
                  <div class="flex flex-col gap-0.5 px-1.5">
                    <button data-testid="new-login" onClick={() => startAdd("login")} class="w-full px-3 py-2 text-left text-xs font-medium text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none">{t("types.login")}</button>
                    <button onClick={() => startAdd("secureNote")} class="w-full px-3 py-2 text-left text-xs font-medium text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none">{t("types.secureNote")}</button>
                    <button onClick={() => startAdd("card")} class="w-full px-3 py-2 text-left text-xs font-medium text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none">{t("types.card")}</button>
                    <button onClick={() => startAdd("identity")} class="w-full px-3 py-2 text-left text-xs font-medium text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none">{t("types.identity")}</button>
                    <button onClick={() => startAdd("sshKey")} class="w-full px-3 py-2 text-left text-xs font-medium text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none">{t("types.sshKey")}</button>
                    <button onClick={() => startAdd("signingKey")} class="w-full px-3 py-2 text-left text-xs font-medium text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none">{t("types.signingKey")}</button>
                  </div>
                  <div class="border-t border-[var(--color-border)] my-1.5 mx-3"></div>
                  <div class="flex flex-col gap-0.5 px-1.5">
                    <button onClick={() => startAdd("bankAccount")} class="w-full px-3 py-2 text-left text-xs font-medium text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none">{t("types.bankAccount")}</button>
                    <button onClick={() => startAdd("driversLicense")} class="w-full px-3 py-2 text-left text-xs font-medium text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none">{t("types.driversLicense")}</button>
                    <button onClick={() => startAdd("passport")} class="w-full px-3 py-2 text-left text-xs font-medium text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none">{t("types.passport")}</button>
                  </div>
                  <div class="border-t border-[var(--color-border)] my-1.5 mx-3"></div>
                  <div class="flex flex-col gap-0.5 px-1.5">
                    <button onClick={() => { setShowAddMenu(false); setShowOpenShared(true); }} class="w-full px-3 py-2 text-left text-xs font-medium text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none">{t("share.openMenuEntry")}</button>
                  </div>
                </div>
                </Show>
              </div>
            }>
              <button
                data-testid="empty-trash"
                onClick={async () => {
                  if (!filteredCiphers().length) return;
                  setShowEmptyTrashConfirm(true);
                }}
                class="px-4 py-2 rounded-xl bg-red-600 hover:bg-red-700 text-white text-xs font-bold transition-all shadow-md active:scale-[0.98] cursor-pointer flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed"
                disabled={!filteredCiphers().length}
              >
                <IconTrash class="w-3.5 h-3.5" />
                {t("vault.emptyTrash")}
              </button>
            </Show>
            </div>
          </div>

          {/* Search Input bar — plain flex, no absolute overlay: WebKitGTK's
             abspos+inset-block path mis-lays the overlay icons on some Linux
             GPU/Wayland stacks (Arch report); flex centers them on every
             engine down to the WebKitGTK 2.44 floor without any positioning */}
          <div class="px-6 pb-4 shrink-0">
            <div class="vault-search flex items-center rounded-xl bg-[var(--color-sidebar)] border border-[var(--color-border)] transition-all focus-within:border-[var(--color-primary)]" data-testid="vault-search">
              <span class="pl-3.5 shrink-0 flex items-center pointer-events-none text-[var(--color-muted)]">
                <IconSearch class="w-4 h-4" />
              </span>
              <input
                type="text"
                autocomplete="off"
                autocorrect="off"
                autocapitalize="off"
                spellcheck="false"
                placeholder={t("vault.searchPlaceholder")}
                value={vault.searchQuery()}
                onInput={(e) => vault.setSearchQuery(e.target.value)}
                class="flex-1 min-w-0 pl-1.5 pr-2 py-2.5 bg-transparent border-0 text-xs text-[var(--color-text)] placeholder-slate-500 outline-none"
              />
              <Show
                when={vault.searchQuery()}
                fallback={
                  <button
                    type="button"
                    data-testid="vault-search-palette-hint"
                    aria-label={t("commandPalette.openHint", { shortcut: paletteShortcut })}
                    title={t("commandPalette.openHint", { shortcut: paletteShortcut })}
                    onClick={() => vault.openPalette?.()}
                    class="mr-2.5 shrink-0 flex items-center cursor-pointer rounded-md palette-keycap px-1.5 py-0.5 text-[11px] font-mono font-bold hover:opacity-85 transition-opacity duration-[var(--motion-duration-fast)]"
                  >
                    <kbd aria-hidden="true" class={`inline-flex items-center leading-none ${isMac ? "gap-[3px]" : "gap-[1px]"}`}>
                      <span>{isMac ? "⌘" : "Ctrl+"}</span>
                      <span>K</span>
                    </kbd>
                  </button>
                }
              >
                <button
                  onClick={() => vault.setSearchQuery("")}
                  class="pr-3 shrink-0 flex items-center text-[var(--color-muted)] hover:text-[var(--color-text)]"
                >
                  ✕
                </button>
              </Show>
            </div>
          </div>

          {/* Table headers */}
          <div class="px-6 py-2 border-b border-[var(--color-border)] text-[10px] font-extrabold uppercase tracking-wider text-[var(--color-muted)] flex items-center shrink-0">
            <span>{t("vault.headerName")}</span>
          </div>

          {/* Scrollable list items */}
          <div class="flex-1 overflow-y-auto p-3" ref={listScrollRef} data-testid="cipher-list-scroll" onScroll={onListScroll}>
            <Show when={`${vault.selectedCategory()}|${vault.selectedFolder() || ""}|${vault.selectedTag() || ""}`} keyed>
              {() => (
                <div class="motion-list-enter space-y-1">
                  <Show when={filteredCiphers().length === 0}>
                    <div class="text-sm text-[var(--color-muted)] text-center py-12 px-4">
                      <IconInbox class="w-8 h-8 text-[var(--color-muted)] opacity-60 mx-auto mb-2" />
                      {t("vault.emptyList")}
                    </div>
                  </Show>

                  <For each={visibleCiphers()}>
                    {(cipher) => <CipherRow cipher={cipher} onSelect={(c) => { setViewCipher(c); vault.setActivePane("detail"); }} active={(viewCipher()?._vault?.slug || "") + ":" + (viewCipher()?.id || "") === (cipher._vault?.slug || "") + ":" + (cipher.id || "")} />}
                  </For>
                </div>
              )}
            </Show>
          </div>
        </div>
      </div>

      {/* Column 3: Main Details / Edit Panel */}
      <div class={`vault__detail motion-vault-switch flex-1 bg-[var(--color-detail)] flex flex-col min-w-0 relative ${switching() ? "opacity-40 scale-[0.99] filter blur-[0.5px]" : "opacity-100 scale-100 filter-none"}`}>

        <Transition name="slide" mode="out-in">
          <Switch>
            <Match when={vault.activePane() === "detail" && viewCipher()}>
              <Show when={viewCipher() && `${viewCipher()._vault?.slug || ""}:${viewCipher().id}`} keyed>
                {/* Keep one parameter so Solid's <Show keyed> remounts on key change and runs <Transition>. */}
                {(_key) => (
                  <CipherDetail
                    cipher={viewCipher()}
                    onEdit={(cipherData) => { setNewCipher(cipherData); vault.setActivePane("edit"); }}
                    onClose={() => { setViewCipher(null); vault.setActivePane("welcome"); }}
                    setViewCipher={setViewCipher}
                    setActivePane={vault.setActivePane}
                    selectedCategory={vault.selectedCategory()}
                    onArchive={() => setShowArchiveConfirm(true)}
                    onDelete={(id) => setShowDeleteConfirm(true)}
                  />
                )}
              </Show>
            </Match>
            <Match when={vault.activePane() === "add"}>
              <AddEditCipherForm
                isEdit={false}
                newCipher={newCipher}
                setNewCipher={setNewCipher}
                folders={vault.folders()}
                tags={vault.tags()}
                onSave={async (attachChanges) => {
                  const id = await vault.addCipher(newCipher(), t);
                  if (id) {
                    await applyAttachmentChanges(id, attachChanges);
                    const added = await vault.getCipher(id, t);
                    if (added) {
                      setViewCipher(added); vault.setActivePane("detail");
                    }
                    setNewCipher({ ...EMPTY_CIPHER });
                  }
                }}
                onCancel={() => { setViewCipher(null); vault.setActivePane("welcome"); }}
              />
            </Match>
            <Match when={vault.activePane() === "edit"}>
              <AddEditCipherForm
                isEdit={true}
                newCipher={newCipher}
                setNewCipher={setNewCipher}
                folders={vault.folders()}
                tags={vault.tags()}
                onSave={async (attachChanges) => {
                  const cipherId = viewCipher().id;
                  const updated = await vault.updateCipher(cipherId, newCipher(), t);
                  if (updated) {
                    const changed = await applyAttachmentChanges(cipherId, attachChanges);
                    const fresh = changed ? await vault.getCipher(cipherId, t) : updated;
                    setViewCipher(fresh || updated);
                    vault.setActivePane("detail");
                  }
                }}
                onCancel={() => vault.setActivePane("detail")}
              />
            </Match>
            <Match when={vault.activePane() === "welcome"}>
              <div class="flex-1 flex flex-col items-center justify-center text-[var(--color-muted)] p-8">
                <div class="w-20 h-20 rounded-3xl bg-[var(--color-sidebar)] border border-[var(--color-border)] flex items-center justify-center text-slate-500 mb-6 shadow-inner">
                  <IconLock class="w-10 h-10 text-[var(--color-primary-strong)] opacity-85" />
                </div>
                <p class="text-xs text-[var(--color-muted)] mt-2 max-w-xs text-center leading-relaxed font-semibold">
                  {t("entry.selectPrompt")}
                </p>
              </div>
            </Match>
          </Switch>
        </Transition>
      </div>

      {/* Phase 6: unlock a locked vault picked from the switcher, in place. */}
      <SwitchUnlockModal
        target={switchUnlockTarget()}
        onClose={() => setSwitchUnlockTarget(null)}
        onUnlocked={async () => {
          // Refresh the switcher first so activeSlug updates and triggers
          // resetNavigation() before refreshCiphers() populates the new vault.
          await switcher.refresh();
          await vault.refreshCiphers(t);
        }}
      />
    </div>
  );
}
