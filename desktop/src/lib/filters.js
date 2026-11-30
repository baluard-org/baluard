/**
 * Pure filter functions for the cipher list.
 * All functions are stateless, testable, and composable.
 */

/** Maps UI category names to daemon cipher type strings. */
export const CATEGORY_TYPE_MAP = {
  "Login": "login",
  "Card": "card",
  "Identity": "identity",
  "Secure note": "secureNote",
  "SSH key": "sshKey",
  "Bank account": "bankAccount",
  "Driver license": "driversLicense",
  "Passport & ID": "passport",
  "Signing key": "signingKey",
};

/** Special categories that don't map 1:1 to a type */
const SPECIAL_CATEGORIES = new Set(["All items", "Favorites", "Passkeys", "TOTP", "Trash", "Archive"]);

/**
 * Select source list based on category.
 */
export function selectSource(category, ciphers, trashCiphers, archivedCiphers) {
  if (category === "Trash") return trashCiphers || [];
  if (category === "Archive") return archivedCiphers || [];
  return ciphers || [];
}

/**
 * Filter ciphers by category.
 * "All items" and "Trash"/"Archive" pass through (source selection handles them).
 */
export function filterByCategory(ciphers, category) {
  if (!category || category === "All items" || category === "Trash" || category === "Archive") {
    return ciphers;
  }
  if (category === "Favorites") {
    return ciphers.filter(c => c.favorite || c._meta?.favorite);
  }
  if (category === "Passkeys") {
    return ciphers.filter(c => {
      const fido2 = c.fido2_credentials || c.kind?.data?.fido2_credentials;
      return Array.isArray(fido2) && fido2.length > 0;
    });
  }
  if (category === "TOTP") {
    return ciphers.filter(c => {
      const uri = c.totp_uri || c.kind?.data?.totp_uri;
      return typeof uri === "string" && uri.length > 0;
    });
  }
  const typeStr = CATEGORY_TYPE_MAP[category];
  if (typeStr) {
    return ciphers.filter(c => (c.type || c._meta?.type) === typeStr);
  }
  return ciphers;
}

/**
 * Sentinel for the sidebar's "No folder" row: a real filter (entries with no
 * folder), distinct from null which means "no folder filter" (All items).
 * Never a folder id the daemon could produce.
 */
export const NO_FOLDER = "__nofolder__";

/**
 * Filter ciphers by folder, including all descendant folders (BFS).
 * NO_FOLDER selects entries with no folder at all; null/undefined means no
 * folder filter (All items).
 */
export function filterByFolder(ciphers, folders, folderId) {
  if (folderId === NO_FOLDER) {
    return ciphers.filter(c => !(c.folder_id || c._meta?.folder_id));
  }
  if (!folderId) return ciphers;
  const allFolders = folders || [];
  const descendantIds = new Set();
  const queue = [folderId];
  while (queue.length > 0) {
    const current = queue.shift();
    descendantIds.add(current);
    allFolders.forEach(f => {
      if (f.parent_id === current) queue.push(f.id);
    });
  }
  return ciphers.filter(c => descendantIds.has(c.folder_id || c._meta?.folder_id));
}

/**
 * Filter ciphers by tag (case-insensitive match).
 */
export function filterByTag(ciphers, tag) {
  if (!tag) return ciphers;
  const lower = tag.toLowerCase();
  return ciphers.filter(c =>
    (c.tags || []).some(t => t.toLowerCase() === lower)
  );
}

/**
 * S3-7c / 4.8: the collection an entry lives in (top-level on fresh
 * rows, _meta on list_full rows).
 */
export function cipherCollectionId(c) {
  return c.collection_id || c._meta?.collection_id || null;
}

/**
 * S3-7c / 4.8: filter ciphers by shared collection.
 */
export function filterByCollection(ciphers, collectionId) {
  if (!collectionId) return ciphers;
  return ciphers.filter(c => cipherCollectionId(c) === collectionId);
}

/**
 * Search ciphers by text query. Matches name, username, URIs, notes,
 * subject, issuer, and custom field NAMES (never field values: hidden
 * values are secrets, and value matching would reveal their presence
 * through search). Name matches surface first; deeper matches follow —
 * both tiers alphabetical, so a vault in creation order does not decide
 * what lands at the top.
 */
export function searchCiphers(ciphers, query) {
  if (!query) return ciphers;
  const q = query.toLowerCase();
  const matched = ciphers.filter(c =>
    c.name?.toLowerCase().includes(q) ||
    c.username?.toLowerCase().includes(q) ||
    (c.uris && c.uris.some(u => (typeof u === "string" ? u : u.uri || "").toLowerCase().includes(q))) ||
    c.notes?.toLowerCase().includes(q) ||
    c.subject?.toLowerCase().includes(q) ||
    c.issuer?.toLowerCase().includes(q) ||
    (c.fields && c.fields.some(f => f.name?.toLowerCase().includes(q)))
  );
  const byName = (a, b) =>
    (a.name ?? "").localeCompare(b.name ?? "", undefined, { numeric: true, sensitivity: "base" });
  const nameHit = c => c.name?.toLowerCase().includes(q) ?? false;
  return [
    ...matched.filter(nameHit).sort(byName),
    ...matched.filter(c => !nameHit(c)).sort(byName),
  ];
}
