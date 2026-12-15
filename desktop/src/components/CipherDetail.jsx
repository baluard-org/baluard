import { createSignal, createEffect, createMemo, onSettled, Show, For } from "solid-js";
import { useAuth } from "../context/AuthContext.jsx";
import { cipherToFlat, optionLabel } from "../lib/cipherSchema.js";
import { cipherCollectionId } from "../lib/filters.js";
import { useVault } from "../context/VaultContext.jsx";
import { useI18n } from "../i18n/index.jsx";
import { copyToClipboard } from "../lib/clipboard.js";
import { daemon } from "../lib/daemon.js";
import { toastError, toastSuccess } from "../context/toastSignal.js";
import { uriStr, formatCardNumber, sanitizeError, formatDateIso } from "../lib/utils.js";
import { SECTION_LABEL } from "../lib/helpers.js";
import { buildAttachDownloadPayload } from "../lib/payload.js";
import { looksLikeMarkdown } from "../lib/markdown.js";
import MarkdownContent from "./MarkdownContent.jsx";
import { IconX, IconCopy, IconCheck, IconLinkSimple, IconDownload, IconPencil, IconArchive, IconTrash, IconRefresh, IconFingerprint, IconEye, IconEyeOff, IconLock, IconNote, IconDots } from "./Icon.jsx";
import ConvertCipherModal from "./ConvertCipherModal.jsx";
import CopyableField from "./CopyableField.jsx";
import TotpWidget, { totpSeedOf } from "./TotpWidget.jsx";

/** G18: a sensitive CopyableField behind the re-prompt gate. While the
 * entry's master-password grant is closed, renders the lock strip instead
 * of the value. All non-gate props forward to CopyableField untouched. */
function GatedField(props) {
  const { t } = useI18n();
  // No splitProps in this Solid build: forward the whole proxy — locked
  // and onUnlock are ignored by CopyableField, everything else passes
  // through untouched.
  return (
    <Show
      when={!props.locked}
      fallback={
        <button
          onClick={props.onUnlock}
          class="flex items-center gap-2 w-full p-3 rounded-xl border border-amber-500/40 bg-amber-500/10 text-xs text-amber-400 hover:bg-amber-500/15 transition-colors cursor-pointer"
        >
          <IconLock class="w-3.5 h-3.5 shrink-0" />
          {t("entry.repromptLocked")}
        </button>
      }
    >
      <CopyableField {...props} />
    </Show>
  );
}
import ShareDialog from "./ShareDialog.jsx";
import { useCopyFeedback } from "../lib/useCopyFeedback.js";
import FocusTrap from "./FocusTrap.jsx";
import ExternalLink from "./ExternalLink.jsx";
import CardBrandDisplay from "./CardBrandDisplay.jsx";
import CipherAvatar from "./CipherAvatar.jsx";

/** Small copy button for the notes header. Copies entire notes content. */
function CopyNotesButton(props) {
  const { t } = useI18n();
  const [copied, copy] = useCopyFeedback();
  async function handleCopy() {
    await copy(props.value);
  }
  return (
    <button
      onClick={handleCopy}
      class="p-1.5 rounded-lg text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)] transition-colors cursor-pointer"
      title={t("entry.copyNotes")}
    >
      <Show when={copied()} fallback={<IconCopy class="w-3.5 h-3.5" />}>
        <span class="copy-feedback"><IconCheck class="w-3.5 h-3.5 text-[var(--color-primary-strong)]" /></span>
      </Show>
    </button>
  );
}

export default function CipherDetail(props) {
  const vault = useVault();
  const { t } = useI18n();

  const [revealPass, setRevealPass] = createSignal(false);
  const [moving, setMoving] = createSignal(false);

  // G18: per-cipher master-password re-prompt. When the entry's reprompt
  // flag is set, sensitive rows (password, history, hidden custom fields)
  // stay behind a 30s grant, matching the daemon reprompt window and the
  // mobile detail gate. The grant resets when the open cipher changes.
  const [repromptOk, setRepromptOk] = createSignal(0);
  const repromptLocked = () => cipher()?.reprompt === true && Date.now() >= repromptOk();
  const openReprompt = (onGrant) =>
    window.__baluardReprompt?.show(() => {
      const runGrant = onGrant;
      const until = Date.now() + 30000;
      setRepromptOk(until);
      // Date.now() is not reactive: without this timer the gate would
      // never re-evaluate at expiry and the grant would live forever.
      setTimeout(() => {
        setRepromptOk((v) => (v === until ? 0 : v));
        setRevealPass(false);
        setShowHistory(false);
        setRevealedHistory(null);
      }, 30000);
      if (typeof runGrant === "function") runGrant();
    });

  // §4.8-5: move the open entry between collections. Admins can move
  // anywhere (and back out to personal); members only where they hold
  // a live write/manage grant — the daemon still validates every move.
  const moveTargets = createMemo(() => {
    const rows = vault.collections() || [];
    const now = Math.floor(Date.now() / 1000);
    return rows.filter(
      (r) =>
        r.access === "admin" ||
        ((r.access === "write" || r.access === "manage") && (!r.expires_at || r.expires_at > now)),
    );
  });
  // Server-derived marker (vault.is_admin_device), not a row count:
  // holds for zero-collection vaults; unknown (null) reads as false so
  // admin-only controls stay hidden until the daemon answers.
  const isAdminDevice = () => vault.isAdmin() === true;
  const currentCollection = () => (cipher() ? cipherCollectionId(cipher()) : null);
  // Review F3: the daemon gates the move on write access to BOTH ends;
  // a member viewing a read-only collection gets a plain label instead
  // of a select that could promise a move the daemon would refuse.
  const sourceWritable = () =>
    isAdminDevice() ||
    !currentCollection() ||
    moveTargets().some((r) => r.id === currentCollection());

  async function moveTo(colId, selectEl) {
    const id = cipher()?.id; // review F8: pin the target across awaits
    if (!id || colId === (currentCollection() || "")) return;
    setMoving(true);
    try {
      await daemon("cipher.set_collection", {
        cipher_id: id,
        collection_id: colId === "" ? null : colId,
      });
      const updated = await vault.refreshCipher(id, t, {
        collection_id: colId === "" ? null : colId,
      });
      await vault.refreshCollections();
      if (updated) props.setViewCipher(updated);
      toastSuccess(t("entry.movedToast"));
    } catch (e) {
      // Review F3: on refusal, snap the select back to the real value.
      if (selectEl) selectEl.value = currentCollection() || "";
      toastError(sanitizeError(e, t));
    } finally {
      setMoving(false);
    }
  }
  const [attachLoading, setAttachLoading] = createSignal(false);
  const [showPasskeyDelete, setShowPasskeyDelete] = createSignal(null); // { cipher_id, credential_id, name, isOnlyAuth }
  const [renamingPk, setRenamingPk] = createSignal(null); // { credential_id, value }
  const [renameSaving, setRenameSaving] = createSignal(false);
  const [showHistory, setShowHistory] = createSignal(false);
  const [revealedHistory, setRevealedHistory] = createSignal(null); // row index
  const [copiedHistoryIdx, setCopiedHistoryIdx] = createSignal(null);
  const [copiedUriIdx, setCopiedUriIdx] = createSignal(null);
  const [showShare, setShowShare] = createSignal(false);
  const [showConvert, setShowConvert] = createSignal(false);
  // Secondary actions (convert/share/archive/delete) collapsed behind one
  // overflow trigger; edit stays the footer's primary button.
  const [showActionsMenu, setShowActionsMenu] = createSignal(false);
  let actionsMenuRef;
  onSettled(() => {
    const handler = (e) => {
      if (actionsMenuRef && !actionsMenuRef.contains(e.target)) setShowActionsMenu(false);
    };
    document.addEventListener("click", handler);
    return () => document.removeEventListener("click", handler);
  });
  const [showNotesModal, setShowNotesModal] = createSignal(false);
  const [notesViewMode, setNotesViewMode] = createSignal("parsed"); // "parsed" | "code"
  const [copiedNotesAll, copyNotesAll] = useCopyFeedback();

  async function deletePasskey() {
    const pk = showPasskeyDelete();
    if (!pk || foreign()) return;
    try {
      await daemon("passkey.delete", JSON.stringify({ id: pk.cipher_id, credential_id: pk.credential_id }));
      setShowPasskeyDelete(null);
      const updated = await vault.refreshCipher(pk.cipher_id, t);
      if (updated) props.setViewCipher(updated);
    } catch (e) {
      toastError(t("passkey.deleteError"));
    }
  }

  async function savePasskeyRename() {
    const r = renamingPk();
    if (!r || renameSaving()) return;
    if (foreign()) return;
    const name = r.value.trim();
    if (!name) return;
    const c = cipher();
    setRenameSaving(true);
    try {
      await daemon("passkey.rename", JSON.stringify({ id: c.id || c._meta?.id, credential_id: r.credential_id, name }));
      setRenamingPk(null);
      const updated = await vault.refreshCipher(c.id || c._meta?.id, t);
      if (updated) props.setViewCipher(updated);
    } catch (e) {
      toastError(t("passkey.renameError"));
    } finally {
      setRenameSaving(false);
    }
  }

  const cipher = () => props.cipher;
  const notesIsMarkdown = createMemo(() => looksLikeMarkdown(cipher()?.notes || ""));
  const notesCodeLines = createMemo(() => (cipher()?.notes || "").split("\n"));

  // Reset the reprompt gate whenever the open entry changes.
  createEffect(
    () => cipher()?.id,
    () => {
      setRepromptOk(0);
      setRevealPass(false);
      setShowNotesModal(false);
    },
  );
  // S2-5: entries from another vault are read-only here — the daemon
  // routes are slug-routed to the ACTIVE vault, so mutations would fail
  // (or worse, target a same-uuid cipher in the wrong vault).
  const foreign = () => !!props.cipher?._vault;

  function startEdit() {
    const c = cipher();
    if (!c || foreign()) return;
    // G18: a protected entry's edit flow goes through the same gate —
    // editing reveals everything anyway.
    if (repromptLocked()) {
      openReprompt(() => props.onEdit(cipherToFlat(c)));
      return;
    }
    props.onEdit(cipherToFlat(c));
  }

  async function doConvert(target) {
    const c = cipher();
    if (!c || foreign()) return;
    const moves = await vault.convertCipher(c.id, target, t);
    if (moves) setShowConvert(false);
  }

  return (
    <div class="h-full flex flex-col justify-between">
      <div class="flex-1 overflow-y-auto px-8 py-4 space-y-6">
        {/* Title Header */}
        <div class="flex items-start gap-5 pb-6 border-b border-[var(--color-border)]">
          <CipherAvatar name={cipher()?.name} size="lg" uri={cipher()?.uris?.length ? uriStr(cipher()?.uris?.[0]) : null} favicon={cipher()?.favicon} />
          <div class="min-w-0 flex-1">
            <h3 class="text-2xl font-bold text-[var(--color-text)] truncate leading-tight select-all">{cipher()?.name || t("entry.untitled")}</h3>
            <div class="flex flex-wrap items-center gap-2 mt-2">
              <span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-[var(--color-sidebar)] text-[var(--color-muted)] border border-[var(--color-border)]">
                <span class="w-1.5 h-1.5 bg-[var(--color-primary)] rounded-full"></span>
                {t("entry.itemType", { type: t("types." + (cipher()?.type || "login")) })}
              </span>
              <Show when={(vault.folders() || []).find(f => f.id === cipher()?.folder_id)}>
                <span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-[var(--color-sidebar)] text-[var(--color-muted)] border border-[var(--color-border)]">
                  <svg class="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" /></svg>
                  {(vault.folders() || []).find(f => f.id === cipher()?.folder_id)?.name}
                </span>
              </Show>
              <For each={cipher()?.tags || []}>
                {tag => (
                  <span class="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs font-semibold bg-[var(--color-primary)]/10 text-[var(--color-primary-strong)] border border-[var(--color-primary)]/20">
                    {tag}
                  </span>
                )}
              </For>
            </div>
          </div>
          <button
            onClick={props.onClose}
            class="p-2 text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-xl transition-colors cursor-pointer"
            title={t("entry.close")}
          >
            <IconX class="w-6 h-6" />
          </button>
        </div>

        {/* Login credentials */}
        <Show when={cipher()?.type === "login" || (!cipher()?.type && cipher()?.username)}>
          <div class="space-y-4">
            <h4 class={SECTION_LABEL}>{t("types.login")}</h4>
            <CopyableField label={t("entry.user")} value={cipher()?.username} />
            <Show
              when={!repromptLocked()}
              fallback={
                <button
                  onClick={openReprompt}
                  class="flex items-center gap-2 w-full p-3 rounded-xl border border-amber-500/40 bg-amber-500/10 text-xs text-amber-400 hover:bg-amber-500/15 transition-colors cursor-pointer"
                >
                  <IconLock class="w-3.5 h-3.5 shrink-0" />
                  {t("entry.repromptLocked")}
                </button>
              }
            >
              <CopyableField
                label={t("entry.pass")}
                value={cipher()?.password}
                isPassword={true}
                showPassword={revealPass()}
                onToggleShow={() => setRevealPass(!revealPass())}
              />
            </Show>

            <Show when={totpSeedOf(cipher())}>
              <TotpWidget cipher={cipher()} />
            </Show>
          </div>
        </Show>

        {/* Passkeys section */}
        <Show when={(cipher()?.type === "login" || !cipher()?.type) && (cipher()?.fido2_credentials?.length > 0)}>
          <div class="space-y-3">
            <h4 class={SECTION_LABEL}>{t("passkey.sectionTitle")}</h4>
            <For each={cipher()?.fido2_credentials || []}>
              {(pk, i) => {
                const created = pk.creation_date ? new Date(pk.creation_date * 1000).toLocaleDateString() : "-";
                const isMissing = pk.private_key_missing;
                return (
                  <div class="p-3 rounded-xl bg-[var(--color-card)] border border-[var(--color-border)] space-y-2">
                    <div class="flex items-center justify-between">
                      <div class="flex items-center gap-2 min-w-0 flex-1">
                        <IconFingerprint class="w-4 h-4 text-[var(--color-primary-strong)] shrink-0" />
                        <Show when={renamingPk()?.credential_id === pk.credential_id} fallback={
                          <span class="text-sm font-semibold text-[var(--color-text)] truncate">{pk.name || pk.rp_name || pk.rp_id}</span>
                        }>
                          <input
                            class="text-sm font-semibold text-[var(--color-text)] bg-[var(--color-sidebar)] border border-[var(--color-primary)]/40 rounded-lg px-2 py-0.5 w-full min-w-0 focus:outline-none"
                            value={renamingPk()?.value ?? ""}
                            onInput={(e) => setRenamingPk((r) => (r ? { ...r, value: e.currentTarget.value } : r))}
                            onKeyDown={(e) => {
                              if (e.key === "Enter") savePasskeyRename();
                              if (e.key === "Escape") setRenamingPk(null);
                            }}
                            ref={(el) => setTimeout(() => { if (el.isConnected) el.focus(); }, 0)}
                            disabled={renameSaving()}
                            aria-label={t("passkey.renameBtn")}
                          />
                        </Show>
                        <Show when={!foreign() && renamingPk()?.credential_id !== pk.credential_id}>
                          <button
                            onClick={() => setRenamingPk({ credential_id: pk.credential_id, value: pk.name || "" })}
                            class="p-1 rounded-lg text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)] transition-colors cursor-pointer shrink-0"
                            title={t("passkey.renameBtn")}
                          >
                            <IconPencil class="w-3.5 h-3.5" />
                          </button>
                        </Show>
                      </div>
                      <Show when={isMissing}>
                        <span class="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-full bg-amber-500/10 text-amber-600 border border-amber-500/20">{t("passkey.imported")}</span>
                      </Show>
                    </div>
                    <div class="grid grid-cols-2 gap-x-4 gap-y-1 text-xs">
                      <div>
                        <span class="text-[var(--color-muted)]">{t("passkey.rp")}</span>
                        <p class="text-[var(--color-text)] font-mono truncate">{pk.rp_id}</p>
                      </div>
                      <Show when={pk.user_name}>
                        <div>
                          <span class="text-[var(--color-muted)]">{t("passkey.user")}</span>
                          <p class="text-[var(--color-text)] truncate">{pk.user_name}</p>
                        </div>
                      </Show>
                      <Show when={pk.counter > 0}>
                        <div>
                          <span class="text-[var(--color-muted)]">{t("passkey.counter")}</span>
                          <p class="text-[var(--color-text)]">{pk.counter}</p>
                        </div>
                      </Show>
                      <div>
                        <span class="text-[var(--color-muted)]">{t("passkey.created")}</span>
                        <p class="text-[var(--color-text)]">{created}</p>
                      </div>
                    </div>
                    <Show when={isMissing}>
                      <p class="text-[10px] text-amber-600">{t("passkey.missingKeyWarning")}</p>
                    </Show>
                    <div class="flex justify-end items-center pt-1">
                      <Show when={renamingPk()?.credential_id === pk.credential_id}>
                        <button
                          onClick={() => savePasskeyRename()}
                          disabled={renameSaving() || !renamingPk()?.value.trim()}
                          class="text-xs text-[var(--color-primary-strong)] hover:underline mr-3 cursor-pointer disabled:opacity-50 disabled:no-underline"
                        >{t("passkey.saveRename")}</button>
                        <button
                          onClick={() => setRenamingPk(null)}
                          class="text-xs text-[var(--color-muted)] hover:underline mr-3 cursor-pointer"
                        >{t("passkey.cancelRename")}</button>
                      </Show>
                      <Show when={!foreign()}>
                      <button
                        onClick={() => {
                          const c = cipher();
                          const fido2 = c?.fido2_credentials || [];
                          const hasPassword = !!c?.password;
                          const hasOtherPasskeys = fido2.length > 1;
                          setShowPasskeyDelete({
                            cipher_id: c.id || c._meta?.id,
                            credential_id: pk.credential_id,
                            name: pk.name || pk.rp_name || pk.rp_id,
                            isOnlyAuth: !hasPassword && !hasOtherPasskeys,
                          });
                        }}
                        class="text-xs text-[var(--color-danger-strong)] hover:text-red-400 transition-colors cursor-pointer"
                      >{t("passkey.deleteBtn")}</button>
                      </Show>
                    </div>
                  </div>
                );
              }}
            </For>
          </div>
        </Show>

        {/* Passkey delete confirmation modal */}
        <Show when={showPasskeyDelete()}>
          <div
                        role="dialog"
            aria-modal="true"
            aria-labelledby="passkey-delete-title"
            class="fixed inset-0 bg-black/50 flex items-center justify-center z-50"
            onClick={(e) => { if (e.target === e.currentTarget) setShowPasskeyDelete(null); }}
          >
            <FocusTrap containerRef={() => document.getElementById("passkey-delete-dialog")} onEscape={() => setShowPasskeyDelete(null)} />
            <div id="passkey-delete-dialog" class="bg-[var(--color-sidebar)] border border-[var(--color-border)] rounded-2xl p-6 max-w-sm w-full shadow-2xl">
              <h3 id="passkey-delete-title" class="text-lg font-bold text-[var(--color-text)] mb-2">{t("passkey.deleteTitle")}</h3>
              <div class="text-sm text-[var(--color-muted)] mb-4 space-y-2">
                <p>{t("passkey.deleteConfirm", { name: showPasskeyDelete().name })}</p>
                <Show when={showPasskeyDelete().isOnlyAuth}>
                  <div class="p-3 rounded-xl bg-red-500/10 border border-red-500/20">
                    <p class="text-red-400 font-semibold text-xs mb-1">{t("passkey.deleteWarningTitle")}</p>
                    <p class="text-red-400/80 text-xs">{t("passkey.deleteOnlyAuth")}</p>
                  </div>
                </Show>
              </div>
              <div class="flex gap-3">
                <button
                  onClick={() => setShowPasskeyDelete(null)}
                  class="flex-1 py-2.5 rounded-xl border border-[var(--color-border)] text-sm font-semibold text-[var(--color-text)] hover:bg-[var(--color-card)] transition-colors cursor-pointer"
                >{t("entry.cancel")}</button>
                <button
                  onClick={deletePasskey}
                  class="flex-1 py-2.5 rounded-xl bg-red-600 hover:bg-red-500 text-white text-sm font-semibold transition-colors cursor-pointer"
                >{t("passkey.deleteBtn")}</button>
              </div>
            </div>
          </div>
        </Show>

        {/* Card fields */}
        <Show when={cipher()?.type === "card"}>
          <div class="space-y-4">
            <h4 class={SECTION_LABEL}>{t("types.card")}</h4>
            <Show when={cipher()?.brand}>
              <CardBrandDisplay number={cipher()?.number || ""} />
            </Show>
            <CopyableField label={t("fields.cardholder")} value={cipher()?.cardholder_name} />
            <GatedField
              locked={repromptLocked()}
              onUnlock={openReprompt}
              label={t("fields.cardNumber")}
              value={formatCardNumber(cipher()?.number)}
              copyValue={cipher()?.number}
            />
            <CopyableField label={t("fields.expMonth") + " / " + t("fields.expYear")} value={cipher()?.exp_month && cipher()?.exp_year ? `${cipher()?.exp_month}/${cipher()?.exp_year}` : null} />
            <GatedField
              locked={repromptLocked()}
              onUnlock={openReprompt}
              label={t("fields.cvv")}
              value={cipher()?.code}
              isPassword={true}
              showPassword={revealPass()}
              onToggleShow={() => setRevealPass(!revealPass())}
            />
          </div>
        </Show>

        {/* Identity fields */}
        <Show when={cipher()?.type === "identity"}>
          <div class="space-y-4">
            <h4 class={SECTION_LABEL}>{t("types.identity")}</h4>
            <CopyableField label={t("fields.fullName")} value={[cipher()?.title, cipher()?.first_name, cipher()?.middle_name, cipher()?.last_name].filter(Boolean).join(" ") || null} />
            <CopyableField label={t("fields.username")} value={cipher()?.username} />
            <CopyableField label={t("fields.company")} value={cipher()?.company} />
            <CopyableField label={t("fields.email")} value={cipher()?.email} />
            <CopyableField label={t("fields.phone")} value={cipher()?.phone} />
            <CopyableField label={t("fields.address")} value={[cipher()?.address1, cipher()?.address2, cipher()?.address3].filter(Boolean).join(", ") || null} />
            <CopyableField label={t("fields.cityStatePostal")} value={[cipher()?.city, cipher()?.state, cipher()?.postal_code].filter(Boolean).join(", ") || null} />
            <CopyableField label={t("fields.country")} value={cipher()?.country} />
            <GatedField
              locked={repromptLocked()}
              onUnlock={openReprompt}
              label={t("fields.ssn")}
              value={cipher()?.ssn}
              isPassword={true}
              showPassword={revealPass()}
              onToggleShow={() => setRevealPass(!revealPass())}
            />
            <GatedField
              locked={repromptLocked()}
              onUnlock={openReprompt}
              label={t("fields.passportNumber")}
              value={cipher()?.passport_number}
              isPassword={true}
              showPassword={revealPass()}
              onToggleShow={() => setRevealPass(!revealPass())}
            />
            <GatedField
              locked={repromptLocked()}
              onUnlock={openReprompt}
              label={t("fields.licenseNumber")}
              value={cipher()?.license_number}
              isPassword={true}
              showPassword={revealPass()}
              onToggleShow={() => setRevealPass(!revealPass())}
            />
          </div>
        </Show>

        {/* SSH Key fields */}
        <Show when={cipher()?.type === "sshKey"}>
          <div class="space-y-4">
            <h4 class={SECTION_LABEL}>{t("types.sshKey")}</h4>
            <CopyableField label={t("fields.publicKey")} value={cipher()?.public_key} />
            <CopyableField label={t("fields.fingerprint")} value={cipher()?.fingerprint} />
            <GatedField
              locked={repromptLocked()}
              onUnlock={openReprompt}
              label={t("fields.privateKey")}
              value={cipher()?.private_key}
              isPassword={true}
              showPassword={revealPass()}
              onToggleShow={() => setRevealPass(!revealPass())}
            />
          </div>
        </Show>

        {/* Signing key & certificates */}
        <Show when={cipher()?.type === "signingKey"}>
          <div class="space-y-4">
            <h4 class={SECTION_LABEL}>{t("types.signingKey")}</h4>
            <Show when={cipher()?.expires_at}>
              {(exp) => {
                const days = () => Math.floor((exp() * 1000 - Date.now()) / 86_400_000);
                const state = () => (days() < 0 ? "expired" : days() <= 30 ? "expiresSoon" : null);
                return (
                  <Show when={state()}>
                    <div
                      data-testid="signing-expiry-badge"
                      class={`text-xs font-semibold px-2.5 py-1 rounded-full w-fit ${state() === "expired" ? "bg-red-500/15 text-[var(--color-danger-strong)]" : "bg-amber-500/15 text-amber-500"}`}
                    >
                      {state() === "expired" ? t("signing.expired") : t("signing.expiresSoon")}
                    </div>
                  </Show>
                );
              }}
            </Show>
            <CopyableField label={t("fields.keySubject")} value={cipher()?.subject} />
            <CopyableField label={t("fields.keyIssuer")} value={cipher()?.issuer} />
            <Show when={cipher()?.expires_at}>
              <CopyableField
                label={t("fields.keyExpires")}
                value={new Date(cipher().expires_at * 1000).toISOString().slice(0, 10)}
              />
            </Show>
            <CopyableField label={t("fields.fingerprint")} value={cipher()?.fingerprint} />
            <CopyableField label={t("fields.publicKey")} value={cipher()?.public_key} />
            <Show when={(cipher()?.certificates || []).length > 0}>
              <For each={cipher()?.certificates || []}>
                {(cert, i) => (
                  <CopyableField
                    label={`${t("fields.certificate")} ${i() + 1}`}
                    value={cert}
                  />
                )}
              </For>
            </Show>
            <GatedField
              locked={repromptLocked()}
              onUnlock={openReprompt}
              label={t("fields.privateKey")}
              value={cipher()?.private_key}
              isPassword={true}
              showPassword={revealPass()}
              onToggleShow={() => setRevealPass(!revealPass())}
            />
            <GatedField
              locked={repromptLocked()}
              onUnlock={openReprompt}
              label={t("fields.keyPassphrase")}
              value={cipher()?.passphrase}
              isPassword={true}
              showPassword={revealPass()}
              onToggleShow={() => setRevealPass(!revealPass())}
            />
          </div>
        </Show>

        {/* Bank Account fields */}
        <Show when={cipher()?.type === "bankAccount"}>
          <div class="space-y-4">
            <h4 class={SECTION_LABEL}>{t("types.bankAccount")}</h4>
            <CopyableField label={t("fields.bankName")} value={cipher()?.bank_name} />
            <CopyableField label={t("fields.nameOnAccount")} value={cipher()?.name_on_account} />
            <CopyableField label={t("fields.accountType")} value={optionLabel("accountType", cipher()?.account_type, t)} />
            <GatedField
              locked={repromptLocked()}
              onUnlock={openReprompt}
              label={t("fields.accountNumber")}
              value={cipher()?.account_number}
            />
            <GatedField
              locked={repromptLocked()}
              onUnlock={openReprompt}
              label={t("fields.routingNumber")}
              value={cipher()?.routing_number}
            />
            <GatedField
              locked={repromptLocked()}
              onUnlock={openReprompt}
              label={t("fields.branchNumber")}
              value={cipher()?.branch_number}
            />
            <CopyableField label={t("fields.swiftCode")} value={cipher()?.swift_code} />
            <CopyableField label={t("fields.iban")} value={cipher()?.iban} />
            <CopyableField label={t("fields.bankPhone")} value={cipher()?.bank_contact_phone} />
            <GatedField
              locked={repromptLocked()}
              onUnlock={openReprompt}
              label={t("fields.pin")}
              value={cipher()?.pin}
              isPassword={true}
              showPassword={revealPass()}
              onToggleShow={() => setRevealPass(!revealPass())}
            />
          </div>
        </Show>

        {/* Driver License fields */}
        <Show when={cipher()?.type === "driversLicense"}>
          <div class="space-y-4">
            <h4 class={SECTION_LABEL}>{t("types.driversLicense")}</h4>
            <CopyableField label={t("fields.fullName")} value={[cipher()?.first_name, cipher()?.middle_name, cipher()?.last_name].filter(Boolean).join(" ") || null} />
            <CopyableField label={t("fields.dateOfBirth")} value={cipher()?.date_of_birth} />
            <GatedField
              locked={repromptLocked()}
              onUnlock={openReprompt}
              label={t("fields.licenseNumber")}
              value={cipher()?.license_number}
            />
            <CopyableField label={t("fields.issuingCountry")} value={cipher()?.issuing_country} />
            <CopyableField label={t("fields.issuingState")} value={cipher()?.issuing_state} />
            <CopyableField label={t("fields.issueDate")} value={cipher()?.issue_date} />
            <CopyableField label={t("fields.expirationDate")} value={cipher()?.expiration_date} />
            <CopyableField label={t("fields.issuingAuthority")} value={cipher()?.issuing_authority} />
            <CopyableField label={t("fields.licenseClass")} value={cipher()?.license_class} />
          </div>
        </Show>

        {/* Passport fields */}
        <Show when={cipher()?.type === "passport"}>
          <div class="space-y-4">
            <h4 class={SECTION_LABEL}>{t("types.passport")}</h4>
            <CopyableField label={t("fields.fullName")} value={[cipher()?.given_name, cipher()?.surname].filter(Boolean).join(" ") || null} />
            <CopyableField label={t("fields.dateOfBirth")} value={cipher()?.date_of_birth} />
            <CopyableField label={t("fields.sex")} value={cipher()?.sex} />
            <CopyableField label={t("fields.birthPlace")} value={cipher()?.birth_place} />
            <CopyableField label={t("fields.nationality")} value={cipher()?.nationality} />
            <CopyableField label={t("fields.issuingCountry")} value={cipher()?.issuing_country} />
            <GatedField
              locked={repromptLocked()}
              onUnlock={openReprompt}
              label={t("fields.passportNumber")}
              value={cipher()?.passport_number}
            />
            <CopyableField label={t("fields.passportType")} value={cipher()?.passport_type} />
            <CopyableField label={t("fields.nationalIdNumber")} value={cipher()?.national_identification_number} />
            <CopyableField label={t("fields.issuingAuthority")} value={cipher()?.issuing_authority} />
            <CopyableField label={t("fields.issueDate")} value={cipher()?.issue_date} />
            <CopyableField label={t("fields.expirationDate")} value={cipher()?.expiration_date} />
          </div>
        </Show>

        {/* Website URI group */}
        <Show when={cipher()?.uris?.length}>
          {(() => {
            // L4 fix: only treat http(s) as already-prefixed URIs. mailto
            // has no // so it needs special handling. The previous regex
            // `/^(https?|mailto):\/\//` broke `mailto:user@example.com` by
            // prepending https://. The new check:
            //   - mailto:user@host   -> keep as-is (no https:// prefix)
            //   - http(s)://...      -> keep as-is
            //   - anything else      -> prepend https://
            const launchHref = (u) => {
              if (!u) return "";
              if (u.startsWith("mailto:")) return u;
              if (/^https?:\/\//i.test(u)) return u;
              return `https://${u}`;
            };
            return (
              <div class="space-y-4 pt-2">
                <h4 class={SECTION_LABEL}>{t("entry.uri")}</h4>
                <For each={cipher()?.uris || []}>
                  {(u, idx) => {
                    const uri = () => uriStr(u);
                    return (
                      <div class="p-3 rounded-xl bg-[var(--color-card)] border border-[var(--color-border)] flex items-center justify-between group hover:border-[var(--color-primary)] transition-all">
                        <ExternalLink
                          href={launchHref(uri())}
                          class="min-w-0 flex-1 text-sm text-[var(--color-accent-strong)] hover:underline font-semibold truncate"
                        >
                          {uri()}
                        </ExternalLink>
                        <button
                          onClick={async () => { await copyToClipboard(uri()); setCopiedUriIdx(idx()); setTimeout(() => setCopiedUriIdx((v) => (v === idx() ? null : v)), 1800); }}
                          class="inline-flex items-center justify-center p-2 rounded-lg text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)] transition-colors"
                          title={t("entry.copyValue")}
                        >
                          <Show when={copiedUriIdx() === idx()} fallback={<IconCopy class="w-5 h-5" />}>
                            <span class="copy-feedback"><IconCheck class="w-5 h-5 text-[var(--color-primary-strong)]" /></span>
                          </Show>
                        </button>
                        <ExternalLink
                          href={launchHref(uri())}
                          class="inline-flex items-center justify-center p-2 rounded-lg text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)] transition-colors"
                          title={t("entry.launchWebsite")}
                        >
                          <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14"/></svg>
                        </ExternalLink>
                      </div>
                    );
                  }}
                </For>
              </div>
            );
          })()}
        </Show>

        {/* Custom Fields */}
        <Show when={cipher()?.custom_fields?.length > 0}>
          <div class="space-y-3 pt-2">
            <h4 class={SECTION_LABEL}>{t("entry.customFields")}</h4>
            <For each={cipher()?.custom_fields || []}>
              {(field) => {
                const isHidden = () => field.field_type === "Hidden";
                const isBoolean = () => field.field_type === "Boolean";
                const [revealCustom, setRevealCustom] = createSignal(false);
                return (
                  <Show when={!isBoolean()} fallback={
                    <div class="flex items-center justify-between py-2">
                      <span class="text-sm text-[var(--color-text)]">{field.name}</span>
                      <span class={`inline-flex items-center gap-1.5 text-xs font-semibold px-2.5 py-1 rounded-full ${field.value === "true" ? "bg-emerald-500/15 text-emerald-400" : "bg-[var(--color-card)] text-[var(--color-muted)]"}`}>
                        <span class={`w-2 h-2 rounded-full ${field.value === "true" ? "bg-emerald-400" : "bg-[var(--color-muted)]"}`} />
                        {field.value === "true" ? t("entry.booleanYes") : t("entry.booleanNo")}
                      </span>
                    </div>
                  }>
                    <Show
                      when={!(isHidden() && repromptLocked())}
                      fallback={
                        <button
                          onClick={openReprompt}
                          class="flex items-center gap-2 w-full p-3 rounded-xl border border-amber-500/40 bg-amber-500/10 text-xs text-amber-400 hover:bg-amber-500/15 transition-colors cursor-pointer"
                        >
                          <IconLock class="w-3.5 h-3.5 shrink-0" />
                          {t("entry.repromptLocked")}
                        </button>
                      }
                    >
                      <CopyableField
                      label={field.name}
                      value={field.value}
                      isPassword={isHidden()}
                      showPassword={revealCustom()}
                      onToggleShow={() => setRevealCustom(!revealCustom())}
                    />
                    </Show>
                  </Show>
                );
              }}
            </For>
          </div>
        </Show>

        {/* Notes */}
        <Show when={cipher()?.notes}>
          <div class="space-y-4 pt-2">
            <h4 class={`${SECTION_LABEL} flex items-center justify-between`}>
              <span>{t("entry.notes")}</span>
              <span class="flex items-center gap-1">
                <button
                  onClick={() => setShowNotesModal(true)}
                  class="p-1.5 rounded-lg text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)] transition-colors cursor-pointer"
                  title={t("entry.viewNotes")}
                  aria-label={t("entry.viewNotes")}
                >
                  <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 3 21 3 21 9" /><polyline points="9 21 3 21 3 15" /><line x1="21" y1="3" x2="14" y2="10" /><line x1="3" y1="21" x2="10" y2="14" /></svg>
                </button>
                <CopyNotesButton value={cipher()?.notes || ""} />
              </span>
            </h4>
            <Show
              when={notesIsMarkdown()}
              fallback={
                <div class="p-4 rounded-xl bg-[var(--color-card)] border border-[var(--color-border)] text-sm text-[var(--color-text)] leading-relaxed font-semibold whitespace-pre-wrap overflow-x-auto select-text">
                  {cipher()?.notes}
                </div>
              }
            >
              <MarkdownContent
                text={cipher()?.notes || ""}
                class="notes-md p-4 rounded-xl bg-[var(--color-card)] border border-[var(--color-border)] text-sm text-[var(--color-text)] leading-relaxed select-text font-mono"
              />
            </Show>
          </div>
        </Show>

        {/* Attachments */}
        <Show when={cipher()?.attachments?.length > 0}>
          <div class="space-y-3 pt-2">
            <h4 class={SECTION_LABEL}>{t("entry.attachments")}</h4>
            <For each={cipher()?.attachments || []}>
              {(attach) => {
                const sizeStr = () => {
                  const s = attach.size;
                  if (s > 1024*1024) return (s/(1024*1024)).toFixed(1) + " MB";
                  if (s > 1024) return (s/1024).toFixed(1) + " KB";
                  return s + ` ${t("common.bytes")}`;
                };
                async function handleDownload() {
                  try {
                    const result = JSON.parse(await daemon("vault.attach_download", JSON.stringify(
                      buildAttachDownloadPayload(cipher().id, attach.id)
                    ), cipher()?._vault?.slug || null));
                    const b64 = result.data_base64;
                    const binary = atob(b64);
                    const bytes = new Uint8Array(binary.length);
                    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
                    const blob = new Blob([bytes]);
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement("a");
                    a.href = url; a.download = attach.filename; a.click();
                    URL.revokeObjectURL(url);
                  } catch(e) { toastError(t("entry.downloadFailed") + ": " + sanitizeError(e, t)); }
                }
                return (
                  <div class="flex items-center justify-between p-3 rounded-xl bg-[var(--color-card)] border border-[var(--color-border)]">
                    <div class="flex items-center gap-2 min-w-0">
                      <IconLinkSimple class="w-4 h-4 text-[var(--color-muted)] shrink-0" />
                      <div class="min-w-0">
                        <div class="text-sm font-semibold text-[var(--color-text)] truncate">{attach.filename}</div>
                        <div class="text-[10px] text-[var(--color-muted)]">{sizeStr()}</div>
                      </div>
                    </div>
                    <div class="flex items-center gap-1 shrink-0 ml-2">
                      <button onClick={handleDownload} class="p-2 rounded-lg text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)] transition-colors cursor-pointer" title={t("common.download")}>
                        <IconDownload class="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                );
              }}
            </For>
          </div>
        </Show>
        {/* Password history (past values, masked until revealed) */}
        <Show when={(cipher()?.password_history?.length || 0) > 0}>
          <div class="space-y-3 pt-2">
            <button
              onClick={() => { if (repromptLocked()) { openReprompt(); return; } setShowHistory(!showHistory()); setRevealedHistory(null); }}
              class={`${SECTION_LABEL} hover:text-[var(--color-text)] transition-colors cursor-pointer`}
            >
              {showHistory() ? "▾ " : "▸ "}{t("entry.passwordHistory", { count: cipher()?.password_history?.length ?? 0 })}
            </button>
            <Show when={showHistory()}>
              <div class="space-y-1.5">
                <For each={cipher()?.password_history || []}>
                  {(h, i) => (
                    <div class="flex items-center justify-between gap-2 p-2 rounded-lg bg-[var(--color-card)] border border-[var(--color-border)]">
                      <span class="text-[10px] text-[var(--color-muted)] shrink-0 w-20">{formatDateIso(h.last_used_date) ?? "—"}</span>
                      <span class="flex-1 font-mono text-xs text-[var(--color-text)] truncate select-all">
                        {revealedHistory() === i() ? h.password : "••••••••"}
                      </span>
                      <button
                        onClick={() => setRevealedHistory(revealedHistory() === i() ? null : i())}
                        class="p-1 rounded-lg text-[var(--color-muted)] hover:text-[var(--color-text)] transition-colors cursor-pointer"
                        title={revealedHistory() === i() ? t("entry.historyHide") : t("entry.historyShow")}
                      >
                        <Show when={revealedHistory() === i()} fallback={<IconEye class="w-3.5 h-3.5" />}>
                          <IconEyeOff class="w-3.5 h-3.5" />
                        </Show>
                      </button>
                      <button
                        onClick={async () => { const idx = i(); await copyToClipboard(h.password); setCopiedHistoryIdx(idx); setTimeout(() => setCopiedHistoryIdx((v) => (v === idx ? null : v)), 1800); }}
                        class="p-1 rounded-lg text-[var(--color-muted)] hover:text-[var(--color-text)] transition-colors cursor-pointer"
                        title={t("entry.copyValue")}
                      >
                        <Show when={copiedHistoryIdx() === i()} fallback={<IconCopy class="w-3.5 h-3.5" />}>
                          <span class="copy-feedback"><IconCheck class="w-3.5 h-3.5 text-[var(--color-primary-strong)]" /></span>
                        </Show>
                      </button>
                    </div>
                  )}
                </For>
              </div>
            </Show>
          </div>
        </Show>

      </div>

      {/* Collection move (§4.8-5) */}
      <Show when={!foreign() && props.selectedCategory !== "Trash" && (currentCollection() || moveTargets().length > 0)}>
        <div class="px-6 py-3 border-t border-[var(--color-border)] flex items-center gap-3">
          <span class="text-xs font-bold text-[var(--color-muted)] shrink-0">{t("entry.collectionLabel")}</span>
          <Show
            when={sourceWritable() && (isAdminDevice() || moveTargets().some((r) => r.id !== currentCollection()))}
            fallback={
              // Review F7: nothing to change — show the name, not a dead select.
              <span class="flex-1 text-xs text-[var(--color-text)]">
                {vault.collections().find((r) => r.id === currentCollection())?.name || t("entry.noCollection")}
              </span>
            }
          >
            <select
              class="flex-1 text-xs bg-[var(--color-card)] border border-[var(--color-border)] rounded-lg px-2 py-1.5 text-[var(--color-text)] cursor-pointer disabled:opacity-50"
              disabled={moving()}
              value={currentCollection() || ""}
              onChange={(e) => void moveTo(e.currentTarget.value, e.currentTarget)}
            >
            <option value={currentCollection() || ""} disabled={!currentCollection()}>
              {currentCollection()
                ? vault.collections().find((r) => r.id === currentCollection())?.name || t("entry.collectionLabel")
                : t("entry.noCollection")}
            </option>
            <Show when={isAdminDevice() && currentCollection()}>
              <option value="">{t("entry.noCollection")}</option>
            </Show>
            <For each={moveTargets().filter((r) => r.id !== currentCollection())}>
              {(r) => <option value={r.id}>{r.name}</option>}
            </For>
            </select>
          </Show>
        </div>
      </Show>

      {/* Footer Details Action bar: edit is primary; convert/share/archive/
         delete collapse behind one overflow trigger (ADR 0125 UI ruling). */}
      <div class="p-6 bg-[var(--color-sidebar)] border-t border-[var(--color-border)] flex items-center justify-between gap-4">
        <Show when={foreign()}>
          <div class="flex-1 py-3 px-4 rounded-xl bg-[var(--color-sidebar)] text-[var(--color-muted)] text-sm text-center border border-[var(--color-border)]">
            {t("vault.readOnlyOtherVault", { name: props.cipher._vault.name })}
          </div>
        </Show>
        <Show when={!foreign() && props.selectedCategory === "Trash"} fallback={
          <Show when={!foreign() && props.selectedCategory === "Archive"} fallback={
            <Show when={!foreign()}>
              <>
                <div class="relative" ref={actionsMenuRef}>
                  <button
                    data-testid="detail-more"
                    aria-label={t("common.moreActions")}
                    title={t("common.moreActions")}
                    onClick={(e) => { e.stopPropagation(); setShowActionsMenu(!showActionsMenu()); }}
                    class="py-3 px-4 rounded-xl bg-[var(--color-sidebar)] text-[var(--color-muted)] border border-[var(--color-border)] hover:bg-[var(--color-card)] font-bold transition-all flex items-center justify-center gap-2 cursor-pointer active:scale-[0.99]"
                  >
                    <IconDots class="w-4 h-4" />
                  </button>
                  <Show when={showActionsMenu()}>
                    <div class="motion-dropdown absolute left-0 bottom-full mb-1.5 bg-[var(--color-card)] border border-[var(--color-border)] rounded-xl shadow-2xl py-1.5 w-56 z-50 whitespace-nowrap overflow-hidden">
                      <div class="flex flex-col gap-0.5 px-1.5">
                        <button
                          data-testid="detail-convert"
                          onClick={() => {
                            setShowActionsMenu(false);
                            if (repromptLocked()) {
                              openReprompt(() => setShowConvert(true));
                              return;
                            }
                            setShowConvert(true);
                          }}
                          class="w-full px-3 py-2 text-left text-xs font-medium text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none"
                        >
                          <IconRefresh class="w-4 h-4" />
                          {t("convert.action")}
                        </button>
                        <button
                          onClick={() => { setShowActionsMenu(false); setShowShare(true); }}
                          class="w-full px-3 py-2 text-left text-xs font-medium text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none"
                        >
                          <IconLinkSimple class="w-4 h-4" />
                          {t("share.action")}
                        </button>
                        <Show
                          when={!cipher().archived}
                          fallback={
                            <button
                              onClick={() => { setShowActionsMenu(false); vault.unarchiveCipher(cipher().id, t).then(() => { props.setViewCipher?.(null); props.setActivePane?.("welcome"); }); }}
                              class="w-full px-3 py-2 text-left text-xs font-medium text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none"
                            >
                              <IconRefresh class="w-4 h-4" />
                              {t("entry.unarchive")}
                            </button>
                          }
                        >
                          <button
                            onClick={() => { setShowActionsMenu(false); props.onArchive?.(); }}
                            class="w-full px-3 py-2 text-left text-xs font-medium text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none"
                          >
                            <IconArchive class="w-4 h-4" />
                            {t("entry.archive")}
                          </button>
                        </Show>
                      </div>
                      <div class="border-t border-[var(--color-border)] my-1.5 mx-3"></div>
                      <div class="flex flex-col gap-0.5 px-1.5">
                        <button
                          data-testid="detail-delete"
                          onClick={() => { setShowActionsMenu(false); props.onDelete?.(cipher().id); }}
                          class="w-full px-3 py-2 text-left text-xs font-bold text-red-600 hover:bg-red-50 rounded-lg flex items-center gap-2.5 cursor-pointer transition-colors outline-none"
                        >
                          <IconTrash class="w-4 h-4" />
                          {t("entry.delete")}
                        </button>
                      </div>
                    </div>
                  </Show>
                </div>
                <button
                  data-testid="detail-edit"
                  onClick={startEdit}
                  class="py-3 px-5 rounded-xl bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] text-[var(--color-primary-text)] font-extrabold transition-all flex items-center justify-center gap-2 cursor-pointer active:scale-[0.99]"
                >
                  <IconPencil class="w-4 h-4" />
                  {t("entry.edit")}
                </button>
              </>
            </Show>
          }>
            <button
              onClick={() => props.onDelete?.(cipher().id)}
              class="py-3 px-4 rounded-xl border font-bold transition-all flex items-center justify-center gap-2 cursor-pointer active:scale-[0.99] btn-active-red"
            >
              <IconTrash class="w-4 h-4" />
              {t("entry.delete")}
            </button>
            <button
              onClick={() => vault.unarchiveCipher(cipher().id, t).then(() => { props.setViewCipher(null); props.setActivePane("welcome"); })}
              class="flex-1 py-3 px-4 rounded-xl border font-extrabold transition-all flex items-center justify-center gap-2 cursor-pointer active:scale-[0.99] btn-active-green"
            >
              <IconRefresh class="w-4 h-4" />
              {t("entry.unarchive")}
            </button>
          </Show>
        }>
          <button
            onClick={() => props.onDelete?.(cipher().id)}
            class="py-3 px-4 rounded-xl border font-bold transition-all flex items-center justify-center gap-2 cursor-pointer active:scale-[0.99] btn-active-red"
          >
            <IconTrash class="w-4 h-4" />
            {t("entry.deletePermanently")}
          </button>
          <button
            data-testid="detail-restore"
            onClick={() => vault.restoreCipher(cipher().id, t).then(() => { props.setViewCipher(null); props.setActivePane("welcome"); })}
            class="flex-1 py-3 px-4 rounded-xl border font-extrabold transition-all flex items-center justify-center gap-2 cursor-pointer active:scale-[0.99] btn-active-green"
          >
            <IconRefresh class="w-4 h-4" />
            {t("entry.restore")}
          </button>
        </Show>
      </div>
      <Show when={showShare()}>
        <ShareDialog cipher={cipher()} onClose={() => setShowShare(false)} />
      </Show>
      <ConvertCipherModal
        show={showConvert()}
        cipher={cipher()}
        onConvert={doConvert}
        onClose={() => setShowConvert(false)}
      />

      {/* Notes reading modal (expand) */}
      <Show when={showNotesModal()}>
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="notes-view-title"
          class="fixed inset-0 bg-black/55 backdrop-blur-[2px] motion-fade flex items-center justify-center z-50 p-4"
          onClick={(e) => { if (e.target === e.currentTarget) setShowNotesModal(false); }}
        >
          <FocusTrap containerRef={() => document.getElementById("notes-view-dialog")} onEscape={() => setShowNotesModal(false)} />
          <div id="notes-view-dialog" class="motion-modal bg-[var(--color-sidebar)] border border-[var(--color-border)] rounded-2xl shadow-2xl w-full max-w-3xl max-h-[85vh] flex flex-col overflow-hidden">
            <div class="flex items-center justify-between gap-4 px-6 py-4 border-b border-[var(--color-border)] shrink-0">
              <div class="flex items-center gap-3 min-w-0">
                <div class="w-9 h-9 rounded-xl bg-[var(--color-card)] border border-[var(--color-border)] flex items-center justify-center text-[var(--color-primary-strong)] shrink-0">
                  <IconNote class="w-4 h-4" />
                </div>
                <div class="min-w-0">
                  <p class="text-[10px] text-[var(--color-muted)] font-extrabold uppercase tracking-wider">{t("entry.notes")}</p>
                  <h3 id="notes-view-title" class="text-base font-bold text-[var(--color-text)] truncate">{cipher()?.name || t("entry.untitled")}</h3>
                </div>
              </div>
              <button
                onClick={() => setShowNotesModal(false)}
                class="p-2 text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-card)] rounded-xl transition-all active:scale-95 cursor-pointer shrink-0"
                title={t("entry.close")}
                aria-label={t("entry.close")}
              >
                <IconX class="w-5 h-5" />
              </button>
            </div>
            <div class="flex items-center justify-between px-6 py-2.5 border-b border-[var(--color-border)] bg-[var(--color-card)]/55 shrink-0 gap-3">
              <div class="inline-flex items-center p-0.5 rounded-xl bg-[var(--color-card)] border border-[var(--color-border)] gap-0.5">
                <button
                  onClick={() => setNotesViewMode("parsed")}
                  aria-pressed={notesViewMode() === "parsed" ? "true" : "false"}
                  data-testid="notes-view-parsed"
                  class={`px-3 py-1.5 rounded-[9px] text-xs font-bold transition-all duration-150 cursor-pointer ${
                    notesViewMode() === "parsed"
                      ? "bg-[var(--color-primary)] text-[var(--color-primary-text)] shadow-sm"
                      : "text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)]/60"
                  }`}
                >
                  {t("entry.notesParsed")}
                </button>
                <button
                  onClick={() => setNotesViewMode("code")}
                  aria-pressed={notesViewMode() === "code" ? "true" : "false"}
                  data-testid="notes-view-code"
                  class={`px-3 py-1.5 rounded-[9px] text-xs font-bold transition-all duration-150 cursor-pointer ${
                    notesViewMode() === "code"
                      ? "bg-[var(--color-primary)] text-[var(--color-primary-text)] shadow-sm"
                      : "text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)]/60"
                  }`}
                >
                  {t("entry.notesCode")}
                </button>
              </div>
              <button
                onClick={() => copyNotesAll(cipher()?.notes || "")}
                data-testid="notes-copy-all"
                class={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-xl border transition-all cursor-pointer shrink-0 ${
                  copiedNotesAll()
                    ? "border-[var(--color-success)]/40 bg-[var(--color-success)]/10 text-[var(--color-primary-strong)]"
                    : "border-[var(--color-border)] bg-[var(--color-card)]/70 text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-card)]"
                }`}
                title={t("entry.copyNotes")}
              >
                <Show when={copiedNotesAll()} fallback={<IconCopy class="w-3.5 h-3.5" />}>
                  <span class="copy-feedback"><IconCheck class="w-3.5 h-3.5 text-[var(--color-primary-strong)]" /></span>
                </Show>
                {copiedNotesAll() ? t("generator.copied") : t("entry.copyNotes")}
              </button>
            </div>
            <div class="flex-1 overflow-y-auto overflow-x-auto px-6 py-5 bg-[var(--color-bg)]/35">
              <div class="rounded-xl bg-[var(--color-card)] border border-[var(--color-border)] p-5">
                <Show
                  when={(cipher()?.notes || "").trim()}
                  fallback={
                    <div class="flex flex-col items-center justify-center py-10 text-center text-[var(--color-muted)]">
                      <IconNote class="w-8 h-8 opacity-45 mb-2.5" />
                      <p class="text-sm">{t("entry.notesEmpty")}</p>
                    </div>
                  }
                >
                  <Show
                    when={notesViewMode() === "code"}
                    fallback={
                      <Show
                        when={notesIsMarkdown()}
                        fallback={
                          <div class="notes-panel-enter whitespace-pre-wrap text-sm text-[var(--color-text)] leading-relaxed font-semibold select-text font-mono">
                            {cipher()?.notes}
                          </div>
                        }
                      >
                        <MarkdownContent text={cipher()?.notes || ""} class="notes-md notes-panel-enter text-sm text-[var(--color-text)] leading-relaxed select-text font-mono" />
                      </Show>
                    }
                  >
                    <div class="notes-code notes-panel-enter text-xs leading-relaxed select-text font-mono" data-testid="notes-code-view">
                      {notesCodeLines().map((line, i) => (
                        <div class="notes-code-line" key={i}>{line === "" ? " " : line}</div>
                      ))}
                    </div>
                  </Show>
                </Show>
              </div>
            </div>
          </div>
        </div>
      </Show>
    </div>
  );
}
