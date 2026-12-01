//! baluard:// deep links: the browser extension opens
//! baluard://entry/<slug>/<cipher-id> to view an entry, or
//! baluard://new/<slug>?uri=..&name=.. to prefill the add-entry form.
//! The URL is untrusted OS input (any local process can fire the scheme),
//! so every segment must match its strict shape or the link is ignored.

use percent_encoding::percent_decode_str;
use serde_json::json;
use tauri::Emitter;

/// One add-form deep link: target vault slug plus the prefill values.
#[derive(Debug, PartialEq, Eq)]
pub struct NewEntryLink {
    pub slug: String,
    pub uri: String,
    pub name: Option<String>,
}

/// Parse a baluard://entry/<slug>/<cipher-id> URL into (slug, cipher_id),
/// with the id lowercased. Query strings and fragments are stripped.
pub fn parse_entry_url(url: &str) -> Option<(String, String)> {
    let rest = url.trim().strip_prefix("baluard://")?;
    let rest = rest.strip_prefix("entry/")?;
    let rest = rest.split(['?', '#']).next()?;
    let mut parts = rest.split('/');
    let slug = parts.next()?;
    let id = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !is_valid_slug(slug) {
        return None;
    }
    let id = normalize_uuid(id)?;
    Some((slug.to_string(), id))
}

/// Parse a baluard://new/<slug>?uri=..&name=.. add-form link. The uri query
/// value is required and must be an http(s) URL; name is optional. Anything
/// outside that shape is dropped.
pub fn parse_new_url(url: &str) -> Option<NewEntryLink> {
    let rest = url.trim().strip_prefix("baluard://")?;
    let rest = rest.strip_prefix("new/")?;
    // Fragment first, then query: the entry parser also drops anything from
    // the first '#' onward.
    let rest = rest.split('#').next()?;
    let (path, query) = rest.split_once('?')?;
    let mut parts = path.split('/');
    let slug = parts.next()?;
    if parts.next().is_some() || !is_valid_slug(slug) {
        return None;
    }
    let mut uri = None;
    let mut name = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        match key {
            "uri" if uri.is_none() => uri = Some(value),
            "name" if name.is_none() => name = Some(value),
            _ => return None,
        }
    }
    let uri = clean_prefill(uri?, 2048)?;
    let scheme = uri.to_ascii_lowercase();
    if !(scheme.starts_with("https://") || scheme.starts_with("http://")) {
        return None;
    }
    // userinfo@host lookalikes (https://good.com@evil.com) are the classic
    // prefill-phishing trick: the authority, not the path, is checked.
    let authority = uri[(scheme.find("://").unwrap() + 3)..]
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.contains('@') {
        return None;
    }
    let name = match name {
        Some(n) => Some(lenient_name(n, 200)),
        None => None,
    };
    Some(NewEntryLink {
        slug: slug.to_string(),
        uri,
        name,
    })
}

/// Percent-decode one query value and bound it: length-capped, UTF-8, and
/// free of control characters (the values land in form fields, so terminal
/// escapes and nulls must not survive).
fn clean_prefill(value: &str, max: usize) -> Option<String> {
    let decoded = percent_decode_str(value).decode_utf8().ok()?;
    if decoded.len() > max || decoded.chars().any(char::is_control) {
        return None;
    }
    Some(decoded.into_owned())
}

/// The tab title rides the name param; titles are user content of unknown
/// length and script, so this never rejects - control characters are
/// stripped and the rest truncates to max bytes on a char boundary.
fn lenient_name(value: &str, max: usize) -> String {
    let cleaned: String = percent_decode_str(value)
        .decode_utf8()
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let mut out = String::new();
    for c in cleaned.chars() {
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}

/// Registry slugs are normalized with the baluard- prefix before they are
/// ever stored, so a link without it cannot name a real vault.
fn is_valid_slug(slug: &str) -> bool {
    let Some(rest) = slug.strip_prefix("baluard-") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn normalize_uuid(id: &str) -> Option<String> {
    let lens = [8, 4, 4, 4, 12];
    let parts: Vec<&str> = id.split('-').collect();
    if parts.len() != lens.len() {
        return None;
    }
    for (part, len) in parts.iter().zip(lens) {
        if part.len() != len || !part.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
    }
    Some(id.to_ascii_lowercase())
}

/// Forward one incoming URL to the webview. Malformed links are dropped
/// silently: there is no UI to explain them to.
pub fn emit_deep_link(app: &tauri::AppHandle, url: &str) {
    if let Some((slug, id)) = parse_entry_url(url) {
        let _ = app.emit("deep-link://entry", json!({ "slug": slug, "id": id }));
        return;
    }
    if let Some(link) = parse_new_url(url) {
        let _ = app.emit(
            "deep-link://new-entry",
            json!({ "slug": link.slug, "uri": link.uri, "name": link.name }),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "c4f62a39-74e8-433b-9fbb-9338a1c3ccf6";

    #[test]
    fn parses_a_valid_link() {
        assert_eq!(
            parse_entry_url(&format!("baluard://entry/baluard-personal/{ID}")),
            Some(("baluard-personal".into(), ID.into()))
        );
    }

    #[test]
    fn lowercases_the_cipher_id() {
        let upper = ID.to_uppercase();
        let (_, id) =
            parse_entry_url(&format!("baluard://entry/baluard-personal/{upper}")).unwrap();
        assert_eq!(id, ID);
    }

    #[test]
    fn strips_query_and_fragment() {
        let url = format!("baluard://entry/baluard-work/{ID}?tab=2");
        assert!(parse_entry_url(&url).is_some());
        let url = format!("baluard://entry/baluard-work/{ID}#x");
        assert!(parse_entry_url(&url).is_some());
    }

    #[test]
    fn rejects_other_schemes_and_paths() {
        assert!(parse_entry_url(&format!("https://entry/baluard-x/{ID}")).is_none());
        assert!(parse_entry_url(&format!("baluard://vault/baluard-x/{ID}")).is_none());
        assert!(parse_entry_url("baluard://entry/baluard-x").is_none());
        assert!(parse_entry_url(&format!("baluard://entry/baluard-x/{ID}/extra")).is_none());
    }

    #[test]
    fn rejects_bad_slugs() {
        assert!(parse_entry_url(&format!("baluard://entry/personal/{ID}")).is_none());
        assert!(parse_entry_url(&format!("baluard://entry/baluard-/{ID}")).is_none());
        assert!(
            parse_entry_url(&format!("baluard://entry/baluard-Per{}/../{ID}", "sonal")).is_none()
        );
        assert!(parse_entry_url(&format!("baluard://entry/baluard-per sonal/{ID}")).is_none());
    }

    #[test]
    fn rejects_bad_uuids() {
        assert!(parse_entry_url("baluard://entry/baluard-x/not-a-uuid").is_none());
        assert!(parse_entry_url("baluard://entry/baluard-x/1234").is_none());
        // Right shape, wrong group lengths.
        assert!(
            parse_entry_url("baluard://entry/baluard-x/1234-456-7890-abcd-ef0123456789").is_none()
        );
        assert!(parse_entry_url(&format!("baluard://entry/baluard-x/{ID}?")).is_some());
    }

    #[test]
    fn parses_a_new_entry_link() {
        let link = parse_new_url(
            "baluard://new/baluard-personal?uri=https%3A%2F%2Fexample.com%2Flogin&name=Example%20Site",
        )
        .unwrap();
        assert_eq!(link.slug, "baluard-personal");
        assert_eq!(link.uri, "https://example.com/login");
        assert_eq!(link.name.as_deref(), Some("Example Site"));
    }

    #[test]
    fn new_entry_name_is_optional() {
        let link =
            parse_new_url("baluard://new/baluard-personal?uri=https%3A%2F%2Fexample.com").unwrap();
        assert_eq!(link.uri, "https://example.com");
        assert_eq!(link.name, None);
    }

    #[test]
    fn new_entry_rejects_incomplete_shapes() {
        assert!(parse_new_url("baluard://new/baluard-personal").is_none());
        assert!(parse_new_url("baluard://new/baluard-personal?name=No%20Uri").is_none());
        assert!(parse_new_url("baluard://new/personal?uri=https%3A%2F%2Fx.test").is_none());
        assert!(
            parse_new_url("baluard://new/baluard-personal/extra?uri=https%3A%2F%2Fx.test")
                .is_none()
        );
        assert!(
            parse_new_url("baluard://new/baluard-personal?uri=https%3A%2F%2Fx.test&bogus=1")
                .is_none()
        );
        assert!(parse_new_url("https://new/baluard-personal?uri=https%3A%2F%2Fx.test").is_none());
    }

    #[test]
    fn new_entry_requires_an_http_uri() {
        assert!(parse_new_url("baluard://new/baluard-personal?uri=ftp%3A%2F%2Fx.test").is_none());
        assert!(
            parse_new_url("baluard://new/baluard-personal?uri=javascript%3Aalert(1)").is_none()
        );
    }

    #[test]
    fn new_entry_caps_and_cleans_prefill_values() {
        let long = format!("https://example.com/{}", "a".repeat(2048));
        assert!(
            parse_new_url(&format!(
                "baluard://new/baluard-personal?uri={}",
                percent_encoding::utf8_percent_encode(&long, percent_encoding::NON_ALPHANUMERIC)
            ))
            .is_none()
        );
        // Encoded control characters never reject the link: the name is
        // sanitized instead (see lenient_name), so the newline is stripped.
        let link = parse_new_url(
            "baluard://new/baluard-personal?uri=https%3A%2F%2Fx.test&name=Bad%0AName",
        )
        .unwrap();
        assert_eq!(link.name.as_deref(), Some("BadName"));
    }

    #[test]
    fn new_entry_strips_fragments_and_accepts_uppercase_schemes() {
        // Fragment after the query is dropped, not appended to the uri.
        let link = parse_new_url(
            "baluard://new/baluard-personal?uri=https%3A%2F%2Fx.test%2Fa&name=X#frag",
        )
        .unwrap();
        assert_eq!(link.uri, "https://x.test/a");
        // Fragment before the query leaves no uri: the link is dropped.
        assert!(
            parse_new_url("baluard://new/baluard-personal#frag?uri=https%3A%2F%2Fx.test").is_none()
        );
        let link =
            parse_new_url("baluard://new/baluard-personal?uri=HTTPS%3A%2F%2FX.TEST").unwrap();
        assert_eq!(link.uri, "HTTPS://X.TEST");
    }

    #[test]
    fn new_entry_rejects_userinfo_lookalikes() {
        assert!(
            parse_new_url("baluard://new/baluard-personal?uri=https%3A%2F%2Fgood.com%40evil.test")
                .is_none()
        );
        // An @ in the path is not userinfo and must stay valid.
        let link = parse_new_url("baluard://new/baluard-personal?uri=https%3A%2F%2Fx.test%2Fu%40v")
            .unwrap();
        assert_eq!(link.uri, "https://x.test/u@v");
        // An @ in the query or fragment is likewise not userinfo; only the
        // authority (before the first /, ? or #) decides.
        let link = parse_new_url(
            "baluard://new/baluard-personal?uri=https%3A%2F%2Fexample.test%3Femail%3Da%40b.test",
        )
        .unwrap();
        assert_eq!(link.uri, "https://example.test?email=a@b.test");
        let link = parse_new_url(
            "baluard://new/baluard-personal?uri=https%3A%2F%2Fx.test%23a%40b",
        )
        .unwrap();
        assert_eq!(link.uri, "https://x.test#a@b");
    }

    #[test]
    fn new_entry_name_survives_multibyte_and_control_characters() {
        // 100 Cyrillic titles = 200 bytes per char pair... each char is 2 bytes,
        // so 150 chars = 300 bytes: truncate, never reject.
        let long = "\u{410}".repeat(150);
        let link = parse_new_url(&format!(
            "baluard://new/baluard-personal?uri=https%3A%2F%2Fx.test&name={}",
            percent_encoding::utf8_percent_encode(&long, percent_encoding::NON_ALPHANUMERIC)
        ))
        .unwrap();
        assert!(link.name.as_deref().unwrap().len() <= 200);
        assert!(link.name.unwrap().chars().all(|c| c == '\u{410}'));
        // Encoded NUL in the name is stripped, not fatal.
        let link = parse_new_url(
            "baluard://new/baluard-personal?uri=https%3A%2F%2Fx.test&name=Bad%00Title",
        )
        .unwrap();
        assert_eq!(link.name.as_deref(), Some("BadTitle"));
    }

    #[test]
    fn new_entry_uri_cap_boundary() {
        let host = "https://x.test/";
        let pad = "a".repeat(2048 - host.len());
        let uri = format!("{host}{pad}");
        let link = parse_new_url(&format!(
            "baluard://new/baluard-personal?uri={}",
            percent_encoding::utf8_percent_encode(&uri, percent_encoding::NON_ALPHANUMERIC)
        ))
        .unwrap();
        assert_eq!(link.uri.len(), 2048);
        // One byte over: rejected.
        let uri = format!("{host}{pad}b");
        assert!(
            parse_new_url(&format!(
                "baluard://new/baluard-personal?uri={}",
                percent_encoding::utf8_percent_encode(&uri, percent_encoding::NON_ALPHANUMERIC)
            ))
            .is_none()
        );
    }
}
