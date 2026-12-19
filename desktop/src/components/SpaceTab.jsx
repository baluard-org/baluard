import { createSignal, onSettled, Show, useContext } from "solid-js";
import { useI18n } from "../i18n/index.jsx";
import { AuthContext } from "../context/AuthContext.jsx";
import { daemon } from "../lib/daemon.js";
import { buildCreatePayload } from "../lib/payload.js";
import { suggestSlug, validateSlug } from "../lib/slug.js";
import { sanitizeError } from "../lib/utils.js";
import { copyToClipboard } from "../lib/clipboard.js";
import { toastError, toastSuccess, toastWarning } from "../context/toastSignal.js";
import { holdPhrase, takeHeldPhrase, clearHeldPhrase } from "../lib/heldPhrase.js";
import ConfirmModal from "./ConfirmModal.jsx";
import TypedConfirmModal from "./TypedConfirmModal.jsx";
import FocusTrap from "./FocusTrap.jsx";

/**
 * S3-9 UI: Space policy. The three §6.5 knobs landed routes-first; this
 * tab is their surface. The daemon is the validator — the tab renders
 * for everyone (desktop tab convention) and a non-admin set refuses
 * with the daemon's plain-language error.
 */
export default function SpaceTab() {
  const { t } = useI18n();
  const auth = useContext(AuthContext);
  const [authority, setAuthority] = createSignal("admins");
  const [viewerExport, setViewerExport] = createSignal(false);
  const [guestSharing, setGuestSharing] = createSignal(true);
  const [trashPolicy, setTrashPolicy] = createSignal("write_scope_can_trash");
  const [joinApproval, setJoinApproval] = createSignal("manual");
  const [quorum, setQuorum] = createSignal(1);
  const [createAuth, setCreateAuth] = createSignal("admins");
  const [pendingOps, setPendingOps] = createSignal([]);
  const [members, setMembers] = createSignal([]);
  const [confirmOp, setConfirmOp] = createSignal(null);
  const [busy, setBusy] = createSignal(false);
  const [spaceTeam, setSpaceTeam] = createSignal(null);
  const [teamBusy, setTeamBusy] = createSignal(false);
  const [showFlipConfirm, setShowFlipConfirm] = createSignal(false);
  const [showCreateFamily, setShowCreateFamily] = createSignal(false);
  const [familyName, setFamilyName] = createSignal("Family");
  const [familyPassword, setFamilyPassword] = createSignal("");
  const [familyConfirm, setFamilyConfirm] = createSignal("");
  const [familyBusy, setFamilyBusy] = createSignal(false);
  const [showConvertFamilyConfirm, setShowConvertFamilyConfirm] = createSignal(false);
  let createFamilyDialogRef;
  // Session-scoped dismissal of the persistent rotate reminder.
  const [rotateDismissed, setRotateDismissed] = createSignal(false);
  // S4-6: advisory org policies. null = nothing published.
  const [policies, setPolicies] = createSignal(null);
  const [policiesBusy, setPoliciesBusy] = createSignal(false);
  // S4-7: recovery kit. null = status not loaded yet.
  const [kitEnabled, setKitEnabled] = createSignal(null);
  const [kitBusy, setKitBusy] = createSignal(false);
  const [kitPhrase, setKitPhrase] = createSignal(null);
  // A blur-lock unmounted the panel before the phrase was confirmed:
  // re-show it from the process-memory holder.
  if (kitPhrase() === null) {
    const heldKit = takeHeldPhrase("kit");
    if (heldKit) setKitPhrase(heldKit);
  }
  const [showKitConfirm, setShowKitConfirm] = createSignal(false);

  onSettled(() => {
    void loadSettings();
    void loadTeam();
    void loadPending();
    void loadPolicies();
    void loadKit();
  });

  async function loadKit() {
    try {
      const r = JSON.parse(await daemon("space.kit_status", {}));
      setKitEnabled(r.enabled === true);
    } catch {
      setKitEnabled(null); // locked, refused, or unavailable
    }
  }

  async function runKitEnable() {
    if (kitBusy()) return;
    setKitBusy(true);
    try {
      const r = JSON.parse(await daemon("space.kit_enable", {}));
      setKitPhrase(r.phrase);
      // Blur-lock can unmount the panel mid-showing; the phrase stays
      // recoverable in process memory until re-shown and confirmed.
      holdPhrase("kit", r.phrase);
      setKitEnabled(true);
      toastSuccess(t("space.kitEnabled"));
    } catch (e) {
      toastError(sanitizeError(e, t));
      await loadKit();
    } finally {
      setKitBusy(false);
    }
  }

  async function runKitDisable() {
    if (kitBusy()) return;
    setKitBusy(true);
    try {
      await daemon("space.kit_disable", {});
      setKitEnabled(false);
      setKitPhrase(null);
      toastSuccess(t("space.kitDisabled"));
    } catch (e) {
      toastError(sanitizeError(e, t));
      await loadKit();
    } finally {
      setKitBusy(false);
    }
  }

  async function loadPolicies() {
    try {
      const r = JSON.parse(await daemon("policies.list", {}));
      setPolicies(r.policies && Object.keys(r.policies).length > 0 ? r.policies : null);
    } catch {
      setPolicies(null); // locked or nothing published
    }
  }

  function recommendedFor(key) {
    return policies()?.[key];
  }

  function policyValue(key) {
    const v = recommendedFor(key);
    if (typeof v === "boolean") return v ? t("settings.enabled") : t("settings.disabled");
    // Enum values render through their existing chip labels, never as
    // raw wire strings.
    const labels = {
      admins: "space.authorityAdmins",
      owners: "space.authorityOwners",
      editors: "space.createEditors",
      write_scope_can_trash: "space.trashWriteScope",
      admins_only: "space.trashAdminsOnly",
      manual: "space.joinManual",
      code: "space.joinCode",
    };
    return labels[v] ? t(labels[v]) : String(v);
  }

  function policyHint(key) {
    return (
      <Show when={recommendedFor(key) !== undefined}>
        <span class="text-[10px] text-[var(--color-primary-strong)] mt-0.5">
          {t("space.policyHint", { value: policyValue(key) })}
        </span>
      </Show>
    );
  }

  async function publishPolicies() {
    if (policiesBusy()) return;
    setPoliciesBusy(true);
    try {
      await daemon("policies.set", {
        space_invite_authority: authority(),
        allow_viewer_export: viewerExport(),
        guest_enabled: guestSharing(),
        trash_policy: trashPolicy(),
        join_approval: joinApproval(),
        quorum_admin_ops: quorum(),
        collection_create_authority: createAuth(),
      });
      toastSuccess(t("space.policyDone"));
      await loadPolicies();
    } catch (e) {
      toastError(sanitizeError(e, t));
    } finally {
      setPoliciesBusy(false);
    }
  }

  async function clearPolicies() {
    if (policiesBusy()) return;
    setPoliciesBusy(true);
    try {
      await daemon("policies.set", {});
      toastSuccess(t("space.policyCleared"));
      await loadPolicies();
    } catch (e) {
      toastError(sanitizeError(e, t));
    } finally {
      setPoliciesBusy(false);
    }
  }

  async function loadPending() {
    try {
      const r = JSON.parse(await daemon("approvals.list", {}));
      setPendingOps(Array.isArray(r.pending) ? r.pending : []);
    } catch {
      setPendingOps([]); // locked or refused — no asks to show
    }
    try {
      const data = JSON.parse(await daemon("members.list"));
      setMembers(Array.isArray(data.members) ? data.members : []);
    } catch {
      setMembers([]); // names fall back to the unknown-member label
    }
  }

  // BL0132 + audit follow-up: a quorum approver must see WHO gains
  // ownership (display name + key fingerprint) before confirming, so a
  // lookalike display name cannot spoof a teammate.
  function formatMemberFingerprint(pubkey) {
    const trimmed = typeof pubkey === "string" ? pubkey.trim() : "";
    if (!trimmed) return "";
    return trimmed.length > 16
      ? `${trimmed.slice(0, 8)}…${trimmed.slice(-8)}`
      : trimmed;
  }

  function memberLabel(id) {
    const m = members().find((x) => x.id === id);
    if (!m) return t("people.unknownMember");
    const name = m.display_name || t("people.unknownMember");
    const fp = formatMemberFingerprint(m.identity_signing_pubkey);
    return fp ? `${name} (${fp})` : name;
  }

  function opSubject(op) {
    if (op.kind === "transfer_ownership") return memberLabel(op.params?.new_member_id);
    if (op.kind === "ownership_claim") return memberLabel(op.params?.new_owner_id || op.initiated_by);
    return null;
  }

  async function approvePending(op) {
    if (busy()) return;
    setBusy(true);
    try {
      if (op.kind === "transfer_ownership") {
        await daemon("members.transfer", { member_id: op.params?.new_member_id });
      } else {
        await daemon("members.claim", { member_id: op.params?.new_owner_id || op.initiated_by });
      }
      await loadPending();
    } catch (e) {
      // The daemon refuses unauthorized approvals; the approver must see
      // that, not a silent row.
      toastError(sanitizeError(e, t));
    } finally {
      setBusy(false);
    }
  }

  async function loadSettings() {
    try {
      const s = JSON.parse(await daemon("space.settings", {}));
      setAuthority(s.space_invite_authority === "owners" ? "owners" : "admins");
      setViewerExport(s.allow_viewer_export === true);
      setGuestSharing(s.guest_enabled === true);
      setTrashPolicy(s.trash_policy === "admins_only" ? "admins_only" : "write_scope_can_trash");
      setJoinApproval(s.join_approval === "code" ? "code" : "manual");
      setQuorum(Math.min(5, Math.max(1, Number(s.quorum_admin_ops) || 1)));
      setCreateAuth(s.collection_create_authority === "editors" ? "editors" : "admins");
    } catch (e) {
      toastError(sanitizeError(e, t));
    }
  }

  async function apply(patch) {
    if (busy()) return;
    setBusy(true);
    try {
      await daemon("space.settings_set", patch);
    } catch (e) {
      toastError(sanitizeError(e, t));
      await loadSettings(); // revert to the daemon's truth
    } finally {
      setBusy(false);
    }
  }

  function changeAuthority(next) {
    if (busy() || next === authority()) return;
    setAuthority(next);
    void apply({ space_invite_authority: next });
  }

  function changeTrashPolicy(next) {
    if (busy() || next === trashPolicy()) return;
    setTrashPolicy(next);
    void apply({ trash_policy: next });
  }

  function changeJoinApproval(next) {
    if (busy() || next === joinApproval()) return;
    setJoinApproval(next);
    void apply({ join_approval: next });
  }

  function changeQuorum(next) {
    if (busy() || next === quorum()) return;
    setQuorum(next);
    void apply({ quorum_admin_ops: next });
  }

  function changeCreateAuth(next) {
    if (busy() || next === createAuth()) return;
    setCreateAuth(next);
    void apply({ collection_create_authority: next });
  }

  function opLabel(kind) {
    const map = {
      rotate_root_key: "space.opRotate",
      member_remove: "space.opRemove",
      transfer_ownership: "space.opTransfer",
      member_reset: "space.opReset",
      space_migrate: "space.opMigrate",
      ownership_claim: "space.opClaim",
      quorum_lower: "space.opLower",
    };
    return map[kind] ? t(map[kind]) : kind;
  }

  async function loadTeam() {
    try {
      setSpaceTeam(JSON.parse(await daemon("space.status", {})));
    } catch {
      setSpaceTeam(null); // locked, refused (member device), or unavailable
    }
  }

  async function runPrepare() {
    if (teamBusy()) return;
    setTeamBusy(true);
    try {
      const r = JSON.parse(await daemon("space.prepare", {}));
      await loadTeam();
      if ((r.missing_wrap_pubkey?.length ?? 0) > 0) {
        toastError(t("space.teamMissing", { n: r.missing_wrap_pubkey.length }));
      }
    } catch (e) {
      toastError(sanitizeError(e, t));
      await loadTeam();
    } finally {
      setTeamBusy(false);
    }
  }

  async function runFlip() {
    if (teamBusy()) return;
    setTeamBusy(true);
    try {
      await daemon("space.flip", {});
      setShowFlipConfirm(false); // TypedConfirmModal does not auto-close
      await loadTeam();
    } catch (e) {
      toastError(sanitizeError(e, t));
      await loadTeam();
    } finally {
      setTeamBusy(false);
    }
  }

  async function runCreateFamily(e) {
    e.preventDefault();
    if (familyBusy()) return;
    const name = familyName().trim();
    const slug = suggestSlug(name);
    if (!name || validateSlug(slug)) {
      toastWarning(t("space.familyCreateInvalidName"));
      return;
    }
    if (familyPassword().length < 8) {
      toastWarning(t("create.errorMinLength"));
      return;
    }
    if (familyPassword() !== familyConfirm()) {
      toastWarning(t("create.errorMismatch"));
      return;
    }
    setFamilyBusy(true);
    try {
      const pw = familyPassword();
      setFamilyPassword("");
      setFamilyConfirm("");
      setShowCreateFamily(false);
      if (auth) {
        auth.setCreatePassword(pw);
        await auth.createVault(t, { slug, name, family: true });
      } else {
        const payload = buildCreatePayload(pw, { slug, name, family: true });
        await daemon("vault.create", JSON.stringify(payload));
        toastSuccess(t("space.familyCreateDone"));
      }
    } catch (err) {
      toastError(sanitizeError(err, t));
    } finally {
      setFamilyBusy(false);
    }
  }

  async function runConvertFamily() {
    if (teamBusy()) return;
    setTeamBusy(true);
    try {
      const r = JSON.parse(await daemon("space.convert_family", {}));
      setShowConvertFamilyConfirm(false);
      if (r.kit_phrase) {
        setKitPhrase(r.kit_phrase);
        holdPhrase("kit", r.kit_phrase);
        setKitEnabled(true);
      }
      toastSuccess(t("space.familyConvertDone"));
      await Promise.all([loadTeam(), loadSettings(), loadKit()]);
    } catch (e) {
      toastError(sanitizeError(e, t));
      await loadTeam();
    } finally {
      setTeamBusy(false);
    }
  }

  async function runRotateRoot() {
    if (teamBusy()) return;
    setTeamBusy(true);
    try {
      await daemon("space.rotate_root", {});
      setRotateDismissed(true);
      toastSuccess(t("space.rotateDone"));
      await loadTeam();
    } catch (e) {
      // Above the quorum threshold this refuses with the pending-ask
      // message; the ask ships to the pending card for a co-admin.
      toastError(sanitizeError(e, t));
    } finally {
      setTeamBusy(false);
    }
  }

  function toggleViewerExport() {
    if (busy()) return;
    const next = !viewerExport();
    setViewerExport(next);
    void apply({ allow_viewer_export: next });
  }

  function toggleGuestSharing() {
    if (busy()) return;
    const next = !guestSharing();
    setGuestSharing(next);
    void apply({ guest_enabled: next });
  }

  const rowLabel = "text-xs font-bold text-[var(--color-text)]";
  const rowDesc = "text-[10px] text-[var(--color-muted)] mt-0.5";
  const chip = (active) =>
    `px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer ${active ? "btn-active-green" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"}`;
  const toggle = (on) =>
    `px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer ${on ? "btn-active-green" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"}`;

  return (
    <div class="space-y-3">
      <p class="text-xs text-[var(--color-muted)] leading-relaxed pb-1">{t("people.sharingSubtitle")}</p>
      {/* Family Space: creating a dedicated Family Space is the default;
          converting an existing personal vault is supported with a warning. */}
      <div class="flex items-center justify-between pb-3 border-b border-[var(--color-border)]">
        <div class="flex flex-col flex-1 pr-4">
          <span class={rowLabel}>{t("space.familyLabel")}</span>
          <span class={rowDesc}>
            {spaceTeam()?.purpose === "family" ? t("space.familyOn") : t("space.familyOff")}
          </span>
        </div>
        <div class="flex gap-2">
          <Show when={spaceTeam()?.purpose === "family"}>
            <span class="px-4 py-2 rounded-xl border text-xs font-bold btn-active-green">
              {t("space.familyOnBadge")}
            </span>
          </Show>
          <Show when={spaceTeam() && !spaceTeam().flipped && !spaceTeam().is_pair && (!spaceTeam().purpose || spaceTeam().purpose === "family")}>
            <button
              disabled={teamBusy()}
              class={chip(false)}
              onClick={() => setShowConvertFamilyConfirm(true)}
            >
              {t("space.familyConvertBtn")}
            </button>
          </Show>
          <button
            disabled={familyBusy()}
            class={chip(spaceTeam()?.purpose !== "family")}
            onClick={() => {
              setFamilyName("Family");
              setFamilyPassword("");
              setFamilyConfirm("");
              setShowCreateFamily(true);
            }}
          >
            {t("space.familyCreateBtn")}
          </button>
        </div>
      </div>

      {/* Team mode (S3-7b): the one-way upgrade. Rendered
          unconditionally — the daemon is the validator, and gating the
          state-creating control on its own state deadlocks fresh
          vaults. */}
      <div class="flex items-center justify-between">
        <div class="flex flex-col flex-1 pr-4">
          <span class={rowLabel}>{t("space.teamLabel")}</span>
          <span class={rowDesc}>
            {spaceTeam() == null ? "\u2026" : spaceTeam().flipped ? t("space.teamOn") : t("space.teamOff")}
          </span>
          <Show when={spaceTeam() && !spaceTeam().flipped && spaceTeam().missing_wrap_pubkey > 0}>
            <span class="text-[10px] text-[var(--color-danger-strong)] mt-0.5">
              {t("space.teamMissing", { n: spaceTeam().missing_wrap_pubkey })}
            </span>
          </Show>
        </div>
        <Show
          when={spaceTeam()?.flipped}
          fallback={
            <div class="flex gap-2">
              <button disabled={teamBusy() || !spaceTeam()} class={chip(false)} onClick={runPrepare}>
                {t("space.teamPrepare")}
              </button>
              <button
                disabled={
                  teamBusy() || !spaceTeam()?.prepared || (spaceTeam()?.missing_wrap_pubkey ?? 0) > 0
                }
                class={chip(spaceTeam()?.prepared === true && (spaceTeam()?.missing_wrap_pubkey ?? 0) === 0)}
                onClick={() => setShowFlipConfirm(true)}
              >
                {t("space.teamUpgrade")}
              </button>
            </div>
          }
        >
          <span class="px-4 py-2 rounded-xl border text-xs font-bold btn-active-green">
            {t("space.teamOnBadge")}
          </span>
        </Show>
      </div>

      {/* S3-7b completion: the flip alone retires keywraps at HEAD; the
          rotation is what retires the keys pre-flip members hold (and
          their copies in git history). The reminder is PERSISTENT — the
          daemon computes needs_rotation from the flip marker's epoch
          until a rotation bumps it. */}
      <Show when={spaceTeam()?.needs_rotation && !rotateDismissed()}>
        <div class="flex items-center justify-between gap-3 px-4 py-3 rounded-xl border border-amber-400/60 bg-amber-400/10">
          <span class="text-xs text-amber-700 dark:text-amber-300">{t("space.rotatePrompt")}</span>
          <div class="flex gap-2">
            <button disabled={teamBusy()} class={chip(false)} onClick={runRotateRoot}>
              {t("space.rotateNow")}
            </button>
            <button disabled={teamBusy()} class={chip(false)} onClick={() => setRotateDismissed(true)}>
              {t("common.dismiss")}
            </button>
          </div>
        </div>
      </Show>

      {/* Who may invite members */}
      <div class="flex items-center justify-between">
        <div class="flex flex-col flex-1 pr-4">
          <span class={rowLabel}>{t("space.inviteAuthorityLabel")}</span>
          <span class={rowDesc}>{t("space.inviteAuthorityDesc")}</span>
          {policyHint("space_invite_authority")}
        </div>
        <div class="flex gap-2">
          <button disabled={busy()} class={chip(authority() === "admins")} onClick={() => changeAuthority("admins")}>
            {t("space.authorityAdmins")}
          </button>
          <button disabled={busy()} class={chip(authority() === "owners")} onClick={() => changeAuthority("owners")}>
            {t("space.authorityOwners")}
          </button>
        </div>
      </div>

      {/* Viewer export */}
      <div class="flex items-center justify-between pt-4 border-t border-[var(--color-border)]">
        <div class="flex flex-col flex-1 pr-4">
          <span class={rowLabel}>{t("space.viewerExportLabel")}</span>
          <span class={rowDesc}>{t("space.viewerExportDesc")}</span>
          {policyHint("allow_viewer_export")}
        </div>
        <button disabled={busy()} class={toggle(viewerExport())} onClick={toggleViewerExport}>
          {viewerExport() ? t("settings.enabled") : t("settings.disabled")}
        </button>
      </div>

      {/* Guest sharing */}
      <div class="flex items-center justify-between pt-4 border-t border-[var(--color-border)]">
        <div class="flex flex-col flex-1 pr-4">
          <span class={rowLabel}>{t("space.guestLabel")}</span>
          <span class={rowDesc}>{t("space.guestDesc")}</span>
          {policyHint("guest_enabled")}
        </div>
        <button disabled={busy()} class={toggle(guestSharing())} onClick={toggleGuestSharing}>
          {guestSharing() ? t("settings.enabled") : t("settings.disabled")}
        </button>
      </div>
      {/* Trash policy */}
      <div class="flex items-center justify-between pt-4 border-t border-[var(--color-border)]">
        <div class="flex flex-col flex-1 pr-4">
          <span class={rowLabel}>{t("space.trashPolicyLabel")}</span>
          <span class={rowDesc}>{t("space.trashPolicyDesc")}</span>
          {policyHint("trash_policy")}
        </div>
        <div class="flex gap-2">
          <button
            disabled={busy()}
            class={chip(trashPolicy() === "write_scope_can_trash")}
            onClick={() => changeTrashPolicy("write_scope_can_trash")}
          >
            {t("space.trashWriteScope")}
          </button>
          <button
            disabled={busy()}
            class={chip(trashPolicy() === "admins_only")}
            onClick={() => changeTrashPolicy("admins_only")}
          >
            {t("space.trashAdminsOnly")}
          </button>
        </div>
      </div>

      {/* Join approval */}
      <div class="flex items-center justify-between pt-4 border-t border-[var(--color-border)]">
        <div class="flex flex-col flex-1 pr-4">
          <span class={rowLabel}>{t("space.joinApprovalLabel")}</span>
          <span class={rowDesc}>{t("space.joinApprovalDesc")}</span>
          {policyHint("join_approval")}
        </div>
        <div class="flex gap-2">
          <button
            disabled={busy()}
            class={chip(joinApproval() === "manual")}
            onClick={() => changeJoinApproval("manual")}
          >
            {t("space.joinManual")}
          </button>
          <button
            disabled={busy()}
            class={chip(joinApproval() === "code")}
            onClick={() => changeJoinApproval("code")}
          >
            {t("space.joinCode")}
          </button>
        </div>
      </div>

      {/* Quorum for sensitive ops (§6.5, decided 2026-09-27) */}
      <div class="flex items-center justify-between pt-4 border-t border-[var(--color-border)]">
        <div class="flex flex-col flex-1 pr-4">
          <span class={rowLabel}>{t("space.quorumLabel")}</span>
          <span class={rowDesc}>{t("space.quorumDesc")}</span>
          {policyHint("quorum_admin_ops")}
        </div>
        <div class="flex flex-col items-end gap-1">
          <div class="flex gap-2">
            {[1, 2, 3].map((n) => (
              <button disabled={busy()} class={chip(quorum() === n)} onClick={() => changeQuorum(n)}>
                {n}
              </button>
            ))}
          </div>
          <span class={rowDesc}>{t("space.quorumCurrent", { n: quorum() })}</span>
        </div>
      </div>

      {/* Who may create collections */}
      <div class="flex items-center justify-between pt-4 border-t border-[var(--color-border)]">
        <div class="flex flex-col flex-1 pr-4">
          <span class={rowLabel}>{t("space.createAuthLabel")}</span>
          <span class={rowDesc}>{t("space.createAuthDesc")}</span>
          {policyHint("collection_create_authority")}
        </div>
        <div class="flex gap-2">
          <button disabled={busy()} class={chip(createAuth() === "admins")} onClick={() => changeCreateAuth("admins")}>
            {t("space.createAdmins")}
          </button>
          <button disabled={busy()} class={chip(createAuth() === "editors")} onClick={() => changeCreateAuth("editors")}>
            {t("space.createEditors")}
          </button>
        </div>
      </div>

      {/* S4-6: advisory org policies — publish current settings as
          recommendations; member surfaces render them as hints. The
          daemon is the validator (SyncTab precedent). */}
      <div class="flex items-center justify-between pt-4 border-t border-[var(--color-border)]">
        <div class="flex flex-col flex-1 pr-4">
          <span class={rowLabel}>{t("space.policyTitle")}</span>
          <span class={rowDesc}>
            {policies()
              ? t("space.policyPublished", { n: Object.keys(policies()).length })
              : t("space.policyNone")}
          </span>
        </div>
        <div class="flex gap-2">
          <Show when={policies()}>
            <button disabled={policiesBusy()} class={chip(false)} onClick={clearPolicies}>
              {t("space.policyClear")}
            </button>
          </Show>
          <button disabled={policiesBusy()} class={chip(false)} onClick={publishPolicies}>
            {t("space.policyPublish")}
          </button>
        </div>
      </div>

      {/* Pending sensitive-op asks (visible when quorum > 1) */}
      <Show when={pendingOps().length > 0}>
        <div class="mt-4 pt-4 border-t border-[var(--color-border)]">
          <span class={rowLabel}>{t("space.pendingTitle")}</span>
          <div class="flex flex-col gap-1 mt-2">
            {pendingOps().map((op) => (
              <div class="flex items-center justify-between text-[11px]">
                <span class="text-[var(--color-text)]">
                  {opLabel(op.kind)}
                  <Show when={opSubject(op)}>
                    <span class="text-[var(--color-muted)]"> — {opSubject(op)}</span>
                  </Show>
                </span>
                <span class="flex items-center gap-2">
                  <span class="text-[var(--color-muted)]">
                    {t("space.pendingItem", { have: op.approvals?.length ?? 0, need: op.required })}
                  </span>
                  {/* §13 review F1: a pending claim is confirmed by
                      repeating the SAME ask — the row now carries the
                      ask's params, so the co-approver approves the
                      claimant named there. A pending transfer works
                      the same way: the owner initiates, an admin
                      confirms the named successor. */}
                  <Show
                    when={
                      op.kind === "ownership_claim" || op.kind === "transfer_ownership"
                    }
                  >
                    <button
                      onClick={() => setConfirmOp(op)}
                      class="px-2 py-0.5 rounded-lg border border-[var(--color-border)] text-[10px] font-bold text-[var(--color-muted)] hover:text-[var(--color-text)] cursor-pointer"
                    >
                      {t("people.approve")}
                    </button>
                  </Show>
                </span>
              </div>
            ))}
          </div>
        </div>
      </Show>

      {/* Restore policy — v1 is single-valued (admins only); rendered
          read-only so the surface shows the full state honestly. */}
      <div class="flex items-center justify-between pt-4 border-t border-[var(--color-border)]">
        <div class="flex flex-col flex-1 pr-4">
          <span class={rowLabel}>{t("space.restorePolicyLabel")}</span>
          <span class={rowDesc}>{t("space.restorePolicyDesc")}</span>
        </div>
        <span class="px-4 py-2 rounded-xl border text-xs font-bold text-[var(--color-muted)]">
          {t("space.restoreAdminsOnly")}
        </span>
      </div>

      {/* S4-7: Space Recovery Kit — the offline phrase that opens the
          Space when every admin device is lost. The daemon gates it. */}
      <div class="flex items-center justify-between pt-4 border-t border-[var(--color-border)]">
        <div class="flex flex-col flex-1 pr-4">
          <span class={rowLabel}>{t("space.kitLabel")}</span>
          <span class={rowDesc}>{t("space.kitDesc")}</span>
        </div>
        <Show
          when={kitEnabled() !== null}
          fallback={<span class="text-[11px] text-[var(--color-muted)]">…</span>}
        >
          <Show
            when={kitEnabled()}
            fallback={
              <button disabled={kitBusy()} class={chip(false)} onClick={runKitEnable}>
                {t("space.kitEnable")}
              </button>
            }
          >
            <button
              disabled={kitBusy()}
              class={chip(false)}
              onClick={() => setShowKitConfirm(true)}
            >
              {t("space.kitDisable")}
            </button>
          </Show>
        </Show>
      </div>

      <Show when={kitPhrase()}>
        <div class="mt-3 p-3 rounded-xl border border-amber-500/40 bg-amber-500/10">
          <div class="text-[11px] font-bold text-amber-500">{t("space.kitPhraseTitle")}</div>
          <div class="text-[11px] text-[var(--color-text)] mt-1">{t("space.kitPhraseWarn")}</div>
          <div class="mt-2 p-2 rounded-lg bg-[var(--color-surface)] font-mono text-[11px] break-words">
            {kitPhrase()}
          </div>
          <div class="flex items-center justify-between mt-2">
            <button
              class="text-[11px] text-[var(--color-muted)] hover:text-[var(--color-text)] cursor-pointer"
              onClick={() => copyToClipboard(kitPhrase())}
            >
              {t("space.kitCopy")}
            </button>
            <button
              class="text-[11px] font-bold text-[var(--color-text)] cursor-pointer"
              onClick={() => {
                setKitPhrase(null);
                clearHeldPhrase("kit");
              }}
            >
              {t("space.kitStored")}
            </button>
          </div>
        </div>
      </Show>

      <TypedConfirmModal
        show={showFlipConfirm()}
        idPrefix="space-flip"
        title={t("space.teamConfirmTitle")}
        body={t("space.teamConfirmBody")}
        confirmLabel={t("space.teamUpgrade")}
        confirmWord="team"
        onConfirm={runFlip}
        onClose={() => setShowFlipConfirm(false)}
      />

      <TypedConfirmModal
        show={showConvertFamilyConfirm()}
        idPrefix="space-convert-family"
        title={t("space.familyConvertConfirmTitle")}
        body={t("space.familyConvertConfirmBody")}
        confirmLabel={t("space.familyConvertBtn")}
        confirmWord="family"
        onConfirm={runConvertFamily}
        onClose={() => setShowConvertFamilyConfirm(false)}
      />

      <Show when={confirmOp()}>
        <ConfirmModal
          show
          idPrefix="space-op-approve"
          title={t("space.pendingConfirmTitle")}
          body={t("space.pendingConfirmBody", {
            op: opLabel(confirmOp()?.kind),
            name: opSubject(confirmOp()) || t("people.unknownMember"),
          })}
          confirmLabel={t("people.approve")}
          onConfirm={() => approvePending(confirmOp())}
          onClose={() => setConfirmOp(null)}
        />
      </Show>

      <Show when={showCreateFamily()}>
        <div
          ref={createFamilyDialogRef}
          role="dialog"
          aria-modal="true"
          aria-labelledby="create-family-title"
          class="fixed inset-0 bg-black/50 flex items-center justify-center z-50"
          onClick={() => !familyBusy() && setShowCreateFamily(false)}
        >
          <FocusTrap containerRef={createFamilyDialogRef} onEscape={() => !familyBusy() && setShowCreateFamily(false)} />
          <form
            onSubmit={runCreateFamily}
            onClick={(e) => e.stopPropagation()}
            class="w-full max-w-sm mx-4 p-6 rounded-2xl bg-[var(--color-sidebar)] border border-[var(--color-border)] shadow-2xl space-y-3"
          >
            <h3 id="create-family-title" class="text-base font-bold text-[var(--color-text)]">
              {t("space.familyCreateTitle")}
            </h3>
            <p class="text-xs text-[var(--color-muted)]">{t("space.familyCreateDesc")}</p>
            <input
              id="space-family-name"
              type="text"
              autocomplete="off"
              value={familyName()}
              placeholder={t("create.namePlaceholder")}
              onInput={(e) => setFamilyName(e.target.value)}
              class="w-full px-3.5 py-2.5 rounded-xl bg-[var(--color-bg)] border border-[var(--color-border)] text-sm text-[var(--color-text)] outline-none focus:border-[var(--color-primary)]"
            />
            <input
              id="space-family-password"
              type="password"
              autocomplete="new-password"
              value={familyPassword()}
              placeholder={t("create.passwordPlaceholder")}
              onInput={(e) => setFamilyPassword(e.target.value)}
              class="w-full px-3.5 py-2.5 rounded-xl bg-[var(--color-bg)] border border-[var(--color-border)] text-sm text-[var(--color-text)] outline-none focus:border-[var(--color-primary)]"
            />
            <input
              id="space-family-confirm"
              type="password"
              autocomplete="new-password"
              value={familyConfirm()}
              placeholder={t("create.confirmPlaceholder")}
              onInput={(e) => setFamilyConfirm(e.target.value)}
              class="w-full px-3.5 py-2.5 rounded-xl bg-[var(--color-bg)] border border-[var(--color-border)] text-sm text-[var(--color-text)] outline-none focus:border-[var(--color-primary)]"
            />
            <div class="flex justify-end gap-2 pt-2">
              <button
                type="button"
                disabled={familyBusy()}
                onClick={() => setShowCreateFamily(false)}
                class={chip(false)}
              >
                {t("common.cancel")}
              </button>
              <button
                type="submit"
                disabled={familyBusy()}
                class={chip(true)}
              >
                {familyBusy() ? t("create.creating") : t("space.familyCreateBtn")}
              </button>
            </div>
          </form>
        </div>
      </Show>

      <ConfirmModal
        show={showKitConfirm()}
        idPrefix="space-kit-disable"
        title={t("space.kitConfirmTitle")}
        body={t("space.kitConfirmBody")}
        confirmLabel={t("space.kitDisable")}
        confirmVariant="danger"
        onConfirm={runKitDisable}
        onClose={() => setShowKitConfirm(false)}
      />
    </div>
  );
}
