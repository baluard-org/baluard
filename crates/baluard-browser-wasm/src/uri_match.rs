use public_suffix::EffectiveTLDProvider;
use regex_lite::Regex;
use std::sync::OnceLock;

#[derive(serde::Deserialize)]
struct Group {
    domains: Vec<String>,
    #[serde(default)]
    excluded: bool,
}

fn global_groups() -> &'static [Group] {
    static GROUPS: OnceLock<Vec<Group>> = OnceLock::new();
    GROUPS.get_or_init(|| {
        serde_json::from_str(include_str!(
            "../../baluard-core/src/resources/global_equivalent_domains.json"
        ))
        .unwrap_or_default()
    })
}

fn is_androidapp(raw: &str) -> bool {
    raw.trim_start()
        .to_ascii_lowercase()
        .starts_with("androidapp://")
}

fn uri_host(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(s).or_else(|_| url::Url::parse(&format!("https://{s}")));
    parsed
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
}

fn registrable_domain(host: &str) -> Option<String> {
    public_suffix::DEFAULT_PROVIDER
        .effective_tld_plus_one(host)
        .ok()
        .map(str::to_ascii_lowercase)
}

fn same_global_group(a: &str, b: &str) -> bool {
    let group_index = |host: &str| {
        let reg = registrable_domain(host).unwrap_or_else(|| host.to_ascii_lowercase());
        global_groups().iter().position(|g| {
            !g.excluded
                && g.domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&reg))
        })
    };
    match (group_index(a), group_index(b)) {
        (Some(ga), Some(gb)) => ga == gb,
        _ => false,
    }
}

fn normalize_url(raw: &str) -> Option<String> {
    let s = raw.trim();
    let u = url::Url::parse(s).ok()?;
    let scheme = u.scheme();
    let host = u.host_str()?;
    let port = match u.port() {
        Some(p) if (scheme == "https" && p == 443) || (scheme == "http" && p == 80) => None,
        other => other,
    };
    let mut out = format!("{scheme}://{}", host.to_ascii_lowercase());
    if let Some(p) = port {
        out.push_str(&format!(":{p}"));
    }
    let path = u.path();
    if path != "/" {
        out.push_str(path);
    }
    if let Some(q) = u.query() {
        out.push('?');
        out.push_str(q);
    }
    Some(out)
}

pub fn uri_matches(strategy: &str, uri: &str, target: &str) -> bool {
    if strategy == "never" {
        return false;
    }
    if strategy != "regex" && is_androidapp(uri) != is_androidapp(target) {
        return false;
    }
    match strategy {
        "regex" => Regex::new(uri).map(|re| re.is_match(target)).unwrap_or(false),
        "startsWith" => match (normalize_url(uri), normalize_url(target)) {
            (Some(a), Some(b)) => {
                b.starts_with(&a)
                    && (a.ends_with('/')
                        || b.len() == a.len()
                        || matches!(
                            b.as_bytes().get(a.len()),
                            Some(b'/') | Some(b'?') | Some(b'#') | Some(b'&')
                        ))
            }
            _ => false,
        },
        "exact" => match (normalize_url(uri), normalize_url(target)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        },
        "host" => match (uri_host(uri), uri_host(target)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        },
        "domain" => match (uri_host(uri), uri_host(target)) {
            (Some(a), Some(b)) => match (registrable_domain(&a), registrable_domain(&b)) {
                (Some(ra), Some(rb)) => ra == rb || same_global_group(&ra, &rb),
                (None, None) => a == b,
                _ => false,
            },
            _ => false,
        },
        _ => false,
    }
}
