// baluard:// deep links. The Rust layer validates the URL shape and emits
// "deep-link://entry" ({slug, id}) or "deep-link://new-entry"
// ({slug, uri, name}); this module routes them to the vault UI.
// While the app is locked the target is stashed and flushed on unlock, so
// navigation can never reveal an entry before authentication.

import { listen } from "@tauri-apps/api/event";

let pending = null;
let unlisten = null;

export function pendingEntry() {
  return pending;
}

export function consumePendingEntry() {
  const entry = pending;
  pending = null;
  return entry;
}

// route(kind, payload) receives "entry" or "new"; isUnlocked gates
// stash-vs-navigate.
export async function initDeepLink(route, isUnlocked) {
  if (unlisten) return;
  const handles = [];
  try {
    handles.push(
      await listen("deep-link://entry", (event) => {
        const entry = normalizeEntry(event?.payload);
        if (!entry) return;
        if (isUnlocked()) route("entry", entry);
        else pending = { kind: "entry", ...entry };
      }),
    );
    handles.push(
      await listen("deep-link://new-entry", (event) => {
        const link = normalizeNewEntry(event?.payload);
        if (!link) return;
        if (isUnlocked()) route("new", link);
        else pending = { kind: "new", ...link };
      }),
    );
  } catch (e) {
    // A partial registration must not leak the channel that did subscribe.
    handles.forEach((off) => off());
    throw e;
  }
  unlisten = handles;
}

export function disposeDeepLink() {
  unlisten?.forEach((off) => off());
  unlisten = null;
  pending = null;
}

export function flushPendingEntry(route) {
  const target = consumePendingEntry();
  if (target) route(target.kind, target);
}

export function normalizeEntry(payload) {
  if (!payload || typeof payload !== "object") return null;
  const slug = typeof payload.slug === "string" ? payload.slug.trim() : "";
  const id = typeof payload.id === "string" ? payload.id.trim().toLowerCase() : "";
  if (!slug.startsWith("baluard-") || !/^[a-z0-9-]+$/.test(slug.slice(8))) return null;
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id)) return null;
  return { slug, id };
}

// The Rust layer already scheme-checks and bounds the uri; re-check here so
// a frontend-only caller of this module cannot bypass it.
export function normalizeNewEntry(payload) {
  if (!payload || typeof payload !== "object") return null;
  const slug = typeof payload.slug === "string" ? payload.slug.trim() : "";
  if (!slug.startsWith("baluard-") || !/^[a-z0-9-]+$/.test(slug.slice(8))) return null;
  const uri = typeof payload.uri === "string" ? payload.uri.trim() : "";
  if (uri.length === 0 || uri.length > 2048) return null;
  const lower = uri.toLowerCase();
  if (!(lower.startsWith("https://") || lower.startsWith("http://"))) return null;
  const rawName = payload.name;
  const name =
    typeof rawName === "string" && rawName.length > 0 && rawName.length <= 200
      ? rawName
      : null;
  return { slug, uri, name };
}
