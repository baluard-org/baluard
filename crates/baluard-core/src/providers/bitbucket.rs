//! Bitbucket Cloud provider: web-OAuth (authorization code) + Atlassian API token.
//!
//! Bitbucket Cloud supports OAuth 2.0 authorization code with Basic client
//! authentication (`client_id:client_secret`) and rotating refresh tokens.
//! Scopes are fixed on the OAuth client at registration time; per-request
//! `scope` parameters are rejected by Bitbucket.
//!
//! API: Bitbucket REST 2.0 (`https://api.bitbucket.org/2.0`).
//! Auth: OAuth as `Authorization: Bearer <token>`; Atlassian API tokens
//! (`email:token`) as HTTP Basic auth. Git HTTPS uses `x-token-auth` for
//! OAuth tokens and `x-bitbucket-api-token-auth` for API tokens.

use async_trait::async_trait;
use secrecy::ExposeSecret;

use super::types::{
    CollaboratorPermission, CollaboratorStatus, ForgeProvider, OAuthStart, Provider,
    ProviderConfig, ProviderError, ProviderInfo, ProviderToken, VaultRepo,
    ensure_client_id_configured, generate_state, now_secs, urlencoding_encode,
};

pub struct BitbucketProvider {
    http: reqwest::Client,
    config: ProviderConfig,
}

impl BitbucketProvider {
    pub fn new() -> Self {
        Self::with_config(ProviderConfig::defaults())
    }

    pub fn with_config(config: ProviderConfig) -> Self {
        let http = super::types::provider_http_client();
        Self { http, config }
    }

    fn client_id(&self) -> String {
        self.config.effective_client_id(Provider::Bitbucket)
    }

    fn client_secret(&self) -> Option<String> {
        // Never send the embedded Bitbucket Cloud secret to a custom instance URL.
        if self.base() != Provider::Bitbucket.default_instance_url() {
            return self
                .config
                .client_secret
                .clone()
                .filter(|s| !s.trim().is_empty());
        }
        self.config
            .effective_client_secret(Provider::Bitbucket)
            .filter(|s| !s.trim().is_empty())
    }

    fn base(&self) -> String {
        self.config.effective_instance_url(Provider::Bitbucket)
    }

    fn api_base(&self) -> String {
        let base = self.base();
        if base == Provider::Bitbucket.default_instance_url() {
            "https://api.bitbucket.org/2.0".to_string()
        } else {
            // Mock servers in unit tests serve both OAuth and /2.0 on one base URL.
            format!("{base}/2.0")
        }
    }

    fn authed_request(
        http: &reqwest::Client,
        method: reqwest::Method,
        url: &str,
        token: &ProviderToken,
    ) -> reqwest::RequestBuilder {
        let access = token.access_token().expose_secret();
        if token.refresh_token().is_none()
            && token.expires_at.is_none()
            && let Some((email, secret)) = access.split_once(':')
        {
            return http.request(method, url).basic_auth(email, Some(secret));
        }
        http.request(method, url).bearer_auth(access)
    }

    fn authed(
        &self,
        method: reqwest::Method,
        url: &str,
        token: &ProviderToken,
    ) -> reqwest::RequestBuilder {
        Self::authed_request(&self.http, method, url, token)
    }

    /// Convert a Bitbucket REST 2.0 repository object into a `VaultRepo`.
    fn repo_to_vault(r: &serde_json::Value) -> Option<VaultRepo> {
        let full_name = r["full_name"].as_str()?.to_string();
        let name = r["slug"]
            .as_str()
            .or_else(|| r["name"].as_str())?
            .to_string();
        let clone_url = r["links"]["clone"]
            .as_array()
            .and_then(|arr| {
                arr.iter()
                    .find(|item| item["name"].as_str() == Some("https"))
                    .and_then(|item| item["href"].as_str())
            })
            .or_else(|| r["clone_url"].as_str())?
            .to_string();
        let private = r
            .get("is_private")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        Some(VaultRepo {
            name,
            full_name,
            clone_url,
            private,
            vault_slug: None,
            vault_id: None,
        })
    }

    /// Fetch and parse `.baluard` at `HEAD` for one repository.
    async fn read_marker(
        http: &reqwest::Client,
        api_base: &str,
        token: &ProviderToken,
        full_name: &str,
    ) -> Option<(Option<String>, Option<String>)> {
        let url = format!("{api_base}/repositories/{full_name}/src/HEAD/.baluard");
        let resp = Self::authed_request(http, reqwest::Method::GET, &url, token)
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let marker: serde_json::Value = resp.json().await.ok()?;
        let slug = marker["slug"].as_str()?.to_string();
        let vault_id = marker["vault_id"].as_str()?.to_string();
        Some((Some(slug), Some(vault_id)))
    }

    /// Paginate `GET /2.0/user/workspaces` to collect workspace slugs.
    async fn list_workspace_slugs(
        &self,
        token: &ProviderToken,
    ) -> Result<Vec<String>, ProviderError> {
        let mut slugs = Vec::new();
        let mut next_url = Some(format!("{}/user/workspaces?pagelen=50", self.api_base()));
        let mut pages = 0u8;
        while let Some(url) = next_url {
            pages = pages.saturating_add(1);
            if pages > 20 {
                break;
            }
            let resp = self
                .authed(reqwest::Method::GET, &url, token)
                .send()
                .await
                .map_err(|e| ProviderError::Api(e.to_string()))?;
            if !resp.status().is_success() {
                let s = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(ProviderError::Api(format!(
                    "list workspaces HTTP {s}: {body}"
                )));
            }
            let page_json: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| ProviderError::Api(e.to_string()))?;
            if let Some(arr) = page_json["values"].as_array() {
                for item in arr {
                    if let Some(slug) = item["workspace"]["slug"]
                        .as_str()
                        .or_else(|| item["slug"].as_str())
                        .filter(|s| !s.is_empty())
                    {
                        slugs.push(slug.to_string());
                    }
                }
            }
            next_url = page_json["next"].as_str().map(str::to_string);
        }
        Ok(slugs)
    }

    async fn fetch_repo(
        &self,
        token: &ProviderToken,
        workspace: &str,
        repo_slug: &str,
    ) -> Result<serde_json::Value, ProviderError> {
        let url = format!("{}/repositories/{workspace}/{repo_slug}", self.api_base());
        let resp = self
            .authed(reqwest::Method::GET, &url, token)
            .send()
            .await
            .map_err(|e| ProviderError::Api(e.to_string()))?;
        let status = resp.status();
        if status.as_u16() == 404 {
            return Err(ProviderError::RepoNotFound(format!(
                "{workspace}/{repo_slug}"
            )));
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ProviderError::Api(format!(
                "get repo HTTP {status}: {body}"
            )));
        }
        resp.json()
            .await
            .map_err(|e| ProviderError::Api(e.to_string()))
    }
}

impl Default for BitbucketProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ForgeProvider for BitbucketProvider {
    fn provider(&self) -> Provider {
        Provider::Bitbucket
    }

    async fn device_flow_start(&self) -> Result<super::types::DeviceFlowSession, ProviderError> {
        Err(ProviderError::Other(
            "Bitbucket does not support device flow. Use web-OAuth or an API token.".into(),
        ))
    }

    async fn device_flow_poll(
        &self,
        _session: &super::types::DeviceFlowSession,
    ) -> Result<super::types::DeviceFlowStatus, ProviderError> {
        Err(ProviderError::Other(
            "Bitbucket does not support device flow.".into(),
        ))
    }

    async fn oauth_start(&self, redirect_uri: &str) -> Result<OAuthStart, ProviderError> {
        let state = generate_state();
        let client_id = self.client_id();
        ensure_client_id_configured(&client_id)?;

        // Do not send `scope`: Bitbucket fixes scopes on the OAuth client
        // and rejects any runtime `scope` not present on the registration.
        // Bitbucket Cloud uses confidential Basic client_secret auth, not PKCE.
        let params = [
            ("client_id", client_id.as_str()),
            ("response_type", "code"),
            ("redirect_uri", redirect_uri),
            ("state", state.as_str()),
        ];

        let query = params
            .iter()
            .map(|(k, v)| format!("{}={}", k, urlencoding_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let auth_url = format!("{}/site/oauth2/authorize?{}", self.base(), query);

        Ok(OAuthStart {
            auth_url,
            code_verifier: String::new(),
            state,
        })
    }

    async fn oauth_exchange(
        &self,
        code: &str,
        _code_verifier: &str,
        redirect_uri: &str,
    ) -> Result<(ProviderToken, ProviderInfo), ProviderError> {
        let client_id = self.client_id();
        ensure_client_id_configured(&client_id)?;
        let client_secret = self.client_secret().ok_or_else(|| {
            ProviderError::AuthFailed(
                "Bitbucket OAuth client secret is not configured. Connect with an API token instead."
                    .into(),
            )
        })?;

        let resp = self
            .http
            .post(format!("{}/site/oauth2/access_token", self.base()))
            .basic_auth(&client_id, Some(&client_secret))
            .header("Accept", "application/json")
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", redirect_uri),
            ])
            .send()
            .await
            .map_err(|e| ProviderError::Api(e.to_string()))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ProviderError::AuthFailed(format!(
                "oauth_exchange HTTP {status}: {body}"
            )));
        }

        let d: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| ProviderError::Api(e.to_string()))?;
        if let Some(err) = d["error"].as_str() {
            return Err(ProviderError::AuthFailed(err.to_string()));
        }

        let access = d["access_token"]
            .as_str()
            .ok_or_else(|| ProviderError::Api("missing access_token".into()))?
            .to_string();
        // Bitbucket renamed `scopes` -> `scope` in late 2026; check `scope` first.
        let scopes = d["scope"]
            .as_str()
            .or_else(|| d["scopes"].as_str())
            .unwrap_or("")
            .to_string();
        let now = now_secs();
        let expires_in = d["expires_in"].as_u64().unwrap_or(7200);

        let token = if let Some(rt) = d["refresh_token"].as_str() {
            ProviderToken::with_refresh(access, rt, now + expires_in, scopes)
        } else {
            let mut t = ProviderToken::new(access, scopes);
            t.expires_at = Some(now + expires_in);
            t
        };

        let info = self.validate_token(&token).await?;
        Ok((token, info))
    }

    async fn authenticate_pat(
        &self,
        pat: &str,
    ) -> Result<(ProviderToken, ProviderInfo), ProviderError> {
        let token = ProviderToken::new(pat.trim(), "");
        let info = self.validate_token(&token).await?;
        Ok((token, info))
    }

    async fn validate_token(&self, token: &ProviderToken) -> Result<ProviderInfo, ProviderError> {
        let resp = self
            .authed(
                reqwest::Method::GET,
                &format!("{}/user", self.api_base()),
                token,
            )
            .send()
            .await
            .map_err(|e| ProviderError::TokenValidation(e.to_string()))?;

        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            return Err(ProviderError::TokenExpired);
        }
        if !resp.status().is_success() {
            let s = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ProviderError::TokenValidation(format!("{s}: {body}")));
        }

        let u: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| ProviderError::TokenValidation(e.to_string()))?;
        let username = u["username"]
            .as_str()
            .or_else(|| u["nickname"].as_str())
            .or_else(|| u["account_id"].as_str())
            .ok_or_else(|| ProviderError::Api("missing username".into()))?
            .to_string();

        Ok(ProviderInfo {
            provider: Provider::Bitbucket,
            username,
            email: u["email"].as_str().map(str::to_string),
            scopes: token.scopes.clone(),
            connected_at: now_secs(),
            instance_url: self.config.instance_url.clone(),
            client_id: self.config.client_id.clone(),
        })
    }

    async fn get_authenticated_user(&self, token: &ProviderToken) -> Result<String, ProviderError> {
        self.validate_token(token).await.map(|i| i.username)
    }

    async fn list_repos(
        &self,
        token: &ProviderToken,
        page: u8,
        per_page: u8,
    ) -> Result<Vec<VaultRepo>, ProviderError> {
        let url = format!(
            "{}/repositories?role=member&page={}&pagelen={}",
            self.api_base(),
            page,
            per_page
        );
        let resp = self
            .authed(reqwest::Method::GET, &url, token)
            .send()
            .await
            .map_err(|e| ProviderError::Api(e.to_string()))?;
        if !resp.status().is_success() {
            let s = resp.status();
            return Err(ProviderError::Api(format!("list_repos HTTP {s}")));
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| ProviderError::Api(e.to_string()))?;
        let arr = body["values"]
            .as_array()
            .ok_or_else(|| ProviderError::Api("list_repos: missing values array".into()))?;
        Ok(arr.iter().filter_map(Self::repo_to_vault).collect())
    }

    async fn detect_vault_repos(
        &self,
        token: &ProviderToken,
    ) -> Result<Vec<VaultRepo>, ProviderError> {
        let workspaces = self.list_workspace_slugs(token).await?;
        let mut found = Vec::new();
        let mut succeeded_any = workspaces.is_empty();
        let mut last_err: Option<ProviderError> = None;
        let api_base = self.api_base();

        for ws in workspaces {
            super::types::assert_safe_segment(&ws, "workspace")?;
            let mut next_url = Some(format!(
                "{}/repositories/{ws}?role=owner&pagelen=50",
                api_base
            ));
            let mut pages = 0u8;
            let mut ws_ok = true;

            while let Some(url) = next_url {
                pages = pages.saturating_add(1);
                if pages > 20 {
                    break;
                }
                let resp = match self.authed(reqwest::Method::GET, &url, token).send().await {
                    Ok(r) => r,
                    Err(e) => {
                        last_err = Some(ProviderError::Api(e.to_string()));
                        ws_ok = false;
                        break;
                    }
                };
                if !resp.status().is_success() {
                    let s = resp.status();
                    last_err = Some(ProviderError::Api(format!("detect_vault_repos HTTP {s}")));
                    ws_ok = false;
                    break;
                }
                let page_json: serde_json::Value = match resp.json().await {
                    Ok(j) => j,
                    Err(e) => {
                        last_err = Some(ProviderError::Api(e.to_string()));
                        ws_ok = false;
                        break;
                    }
                };
                let arr = match page_json["values"].as_array() {
                    Some(a) if !a.is_empty() => a.clone(),
                    _ => break,
                };

                let page_repos: Vec<(serde_json::Value, Option<(Option<String>, Option<String>)>)> = {
                    let mut tasks = tokio::task::JoinSet::new();
                    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
                    // Probes race, but the caller-facing order must stay the
                    // API's listing order, so carry the index through the
                    // JoinSet and re-sort after join (completion order is
                    // scheduler-dependent).
                    for (probe_idx, r) in arr.into_iter().enumerate() {
                        let http = self.http.clone();
                        let api_base = api_base.clone();
                        let token_clone = token.clone();
                        let sem = sem.clone();
                        if let Some(full_name) = r["full_name"].as_str().map(str::to_string) {
                            tasks.spawn(async move {
                                let _permit = sem.acquire_owned().await;
                                let marker =
                                    Self::read_marker(&http, &api_base, &token_clone, &full_name)
                                        .await;
                                (probe_idx, r, marker)
                            });
                        }
                    }
                    let mut results = Vec::new();
                    while let Some(res) = tasks.join_next().await {
                        if let Ok((probe_idx, r, marker)) = res {
                            results.push((probe_idx, r, marker));
                        }
                    }
                    results.sort_by_key(|(probe_idx, _, _)| *probe_idx);
                    results
                        .into_iter()
                        .map(|(_, r, marker)| (r, marker))
                        .collect()
                };

                for (r, marker) in page_repos {
                    if let Some((slug, vault_id)) = marker {
                        let mut repo = match Self::repo_to_vault(&r) {
                            Some(v) => v,
                            None => continue,
                        };
                        repo.vault_slug = slug;
                        repo.vault_id = vault_id;
                        found.push(repo);
                    }
                }

                next_url = page_json["next"].as_str().map(str::to_string);
            }

            if ws_ok {
                succeeded_any = true;
            }
        }

        if !succeeded_any && let Some(err) = last_err {
            return Err(err);
        }

        Ok(found)
    }

    async fn create_private_repo(
        &self,
        token: &ProviderToken,
        name: &str,
    ) -> Result<VaultRepo, ProviderError> {
        super::types::assert_safe_segment(name, "repository")?;
        let workspaces = self.list_workspace_slugs(token).await?;
        let workspace = workspaces.into_iter().next().ok_or_else(|| {
            ProviderError::Other(
                "Your Bitbucket account has no workspace yet. Create one at https://bitbucket.org/account/workspaces/ and try again."
                    .into(),
            )
        })?;
        super::types::assert_safe_segment(&workspace, "workspace")?;

        let repo_slug = name.to_ascii_lowercase();
        let url = format!("{}/repositories/{workspace}/{repo_slug}", self.api_base());
        let resp = self
            .authed(reqwest::Method::POST, &url, token)
            .json(&serde_json::json!({
                "scm": "git",
                "is_private": true,
                "name": name,
            }))
            .send()
            .await
            .map_err(|e| ProviderError::Api(e.to_string()))?;

        let status = resp.status();
        let r: serde_json::Value = if status.is_success() {
            resp.json()
                .await
                .map_err(|e| ProviderError::Api(e.to_string()))?
        } else if matches!(status.as_u16(), 400 | 409) {
            let body = resp.text().await.unwrap_or_default();
            match self.fetch_repo(token, &workspace, &repo_slug).await {
                Ok(existing) => {
                    if existing["is_private"].as_bool() != Some(true) {
                        return Err(ProviderError::RepoPublic(format!(
                            "repo '{workspace}/{repo_slug}' already exists and is public (safety abort)."
                        )));
                    }
                    existing
                }
                Err(_) => {
                    return Err(ProviderError::Api(format!(
                        "create repo HTTP {status}: {body}"
                    )));
                }
            }
        } else {
            let body = resp.text().await.unwrap_or_default();
            return Err(ProviderError::Api(format!(
                "create repo HTTP {status}: {body}"
            )));
        };

        if r["is_private"].as_bool() != Some(true) {
            let mut cleanup = String::new();
            if let Some(full) = r["full_name"].as_str() {
                let removed = self
                    .authed(
                        reqwest::Method::DELETE,
                        &format!("{}/repositories/{}", self.api_base(), full),
                        token,
                    )
                    .send()
                    .await
                    .map(|r| r.status().is_success())
                    .unwrap_or(false);
                if !removed {
                    cleanup = " It could not be deleted automatically — delete it on the site."
                        .to_string();
                }
            }
            return Err(ProviderError::RepoPublic(format!(
                "repo '{name}' was created non-private (safety abort).{cleanup}"
            )));
        }

        Self::repo_to_vault(&r).ok_or_else(|| ProviderError::Api("missing repo fields".into()))
    }

    async fn delete_repo(
        &self,
        token: &ProviderToken,
        owner: &str,
        name: &str,
    ) -> Result<(), ProviderError> {
        super::types::assert_safe_segment(owner, "owner")?;
        super::types::assert_safe_segment(name, "repository")?;
        let url = format!("{}/repositories/{owner}/{name}", self.api_base());
        let resp = self
            .authed(reqwest::Method::DELETE, &url, token)
            .send()
            .await
            .map_err(|e| ProviderError::Api(e.to_string()))?;

        if !resp.status().is_success() {
            if resp.status().as_u16() == 404 {
                return Err(ProviderError::RepoNotFound(format!(
                    "delete repo: {owner}/{name} not found (already deleted?)"
                )));
            }
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ProviderError::Api(format!(
                "delete repo HTTP {status}: {body}"
            )));
        }
        Ok(())
    }

    async fn add_collaborator(
        &self,
        _token: &ProviderToken,
        _owner: &str,
        _repo: &str,
        _username: &str,
        _permission: CollaboratorPermission,
    ) -> Result<CollaboratorStatus, ProviderError> {
        Err(ProviderError::Other(
            "Bitbucket collaborator management by username is not supported yet.".into(),
        ))
    }

    async fn collaborator_status(
        &self,
        _token: &ProviderToken,
        _owner: &str,
        _repo: &str,
        _username: &str,
    ) -> Result<CollaboratorStatus, ProviderError> {
        Err(ProviderError::Other(
            "Bitbucket collaborator lookup by username is not supported yet.".into(),
        ))
    }

    async fn remove_collaborator(
        &self,
        _token: &ProviderToken,
        _owner: &str,
        _repo: &str,
        _username: &str,
    ) -> Result<(), ProviderError> {
        Err(ProviderError::Other(
            "Bitbucket collaborator removal by username is not supported yet.".into(),
        ))
    }

    async fn add_deploy_key(
        &self,
        token: &ProviderToken,
        owner: &str,
        repo: &str,
        title: &str,
        public_key: &str,
    ) -> Result<u64, ProviderError> {
        super::types::assert_safe_segment(owner, "owner")?;
        super::types::assert_safe_segment(repo, "repository")?;
        let url = format!(
            "{}/repositories/{owner}/{repo}/deploy-keys",
            self.api_base()
        );
        let resp = self
            .authed(reqwest::Method::POST, &url, token)
            .json(&serde_json::json!({
                "label": title,
                "key": public_key,
            }))
            .send()
            .await
            .map_err(|e| ProviderError::Api(e.to_string()))?;
        let status = resp.status();
        let body = resp.json::<serde_json::Value>().await.unwrap_or_default();
        if !status.is_success() {
            return Err(ProviderError::Api(format!(
                "add deploy key HTTP {status}: {body}"
            )));
        }
        body.get("id")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| ProviderError::Api(format!("add deploy key: no id in {body}")))
    }

    async fn list_deploy_keys(
        &self,
        token: &ProviderToken,
        owner: &str,
        repo: &str,
    ) -> Result<Vec<super::types::DeployKey>, ProviderError> {
        super::types::assert_safe_segment(owner, "owner")?;
        super::types::assert_safe_segment(repo, "repository")?;
        let url = format!(
            "{}/repositories/{owner}/{repo}/deploy-keys",
            self.api_base()
        );
        let resp = self
            .authed(reqwest::Method::GET, &url, token)
            .send()
            .await
            .map_err(|e| ProviderError::Api(e.to_string()))?;
        let status = resp.status();
        let body = resp.json::<serde_json::Value>().await.unwrap_or_default();
        if !status.is_success() {
            return Err(ProviderError::Api(format!(
                "list deploy keys HTTP {status}: {body}"
            )));
        }
        let arr = body
            .get("values")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ProviderError::Api("list deploy keys: missing values array".into()))?;
        Ok(arr
            .iter()
            .map(|k| super::types::DeployKey {
                id: k.get("id").and_then(|v| v.as_u64()).unwrap_or(0),
                title: k
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                key: k
                    .get("key")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                // Bitbucket deploy keys are read-only by definition.
                read_only: true,
            })
            .collect())
    }

    async fn remove_deploy_key(
        &self,
        token: &ProviderToken,
        owner: &str,
        repo: &str,
        key_id: u64,
    ) -> Result<(), ProviderError> {
        super::types::assert_safe_segment(owner, "owner")?;
        super::types::assert_safe_segment(repo, "repository")?;
        let url = format!(
            "{}/repositories/{owner}/{repo}/deploy-keys/{key_id}",
            self.api_base()
        );
        let resp = self
            .authed(reqwest::Method::DELETE, &url, token)
            .send()
            .await
            .map_err(|e| ProviderError::Api(e.to_string()))?;
        match resp.status().as_u16() {
            204 | 404 => Ok(()),
            s => {
                let body = resp.text().await.unwrap_or_default();
                Err(ProviderError::Api(format!(
                    "remove deploy key HTTP {s}: {body}"
                )))
            }
        }
    }

    async fn revoke_token(&self, _token: &ProviderToken) -> Result<(), ProviderError> {
        // Bitbucket Cloud has no self-revoke endpoint for OAuth tokens;
        // users revoke authorizations from Bitbucket Personal Settings.
        Ok(())
    }

    async fn refresh_token(
        &self,
        token: &ProviderToken,
    ) -> Result<Option<ProviderToken>, ProviderError> {
        let Some(rt) = token.refresh_token() else {
            return Ok(None);
        };
        let rt_plain = rt.expose_secret();
        let client_id = self.client_id();
        let client_secret = self.client_secret().ok_or_else(|| {
            ProviderError::AuthFailed(
                "Bitbucket OAuth client secret is missing; cannot refresh token.".into(),
            )
        })?;

        let resp = self
            .http
            .post(format!("{}/site/oauth2/access_token", self.base()))
            .basic_auth(&client_id, Some(&client_secret))
            .header("Accept", "application/json")
            .form(&[("grant_type", "refresh_token"), ("refresh_token", rt_plain)])
            .send()
            .await
            .map_err(|e| ProviderError::Api(format!("refresh failed: {e}")))?;

        if !resp.status().is_success() {
            let st = resp.status().as_u16();
            return match st {
                400 | 401 => Err(ProviderError::AuthFailed(format!("refresh HTTP {st}"))),
                _ => Err(ProviderError::Transient(format!("refresh HTTP {st}"))),
            };
        }
        let d: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| ProviderError::Api(e.to_string()))?;
        let access = d["access_token"]
            .as_str()
            .ok_or_else(|| ProviderError::Api("refresh missing access_token".into()))?
            .to_string();
        let expires_in = d["expires_in"].as_u64().unwrap_or(7200);
        let scopes = d["scope"]
            .as_str()
            .or_else(|| d["scopes"].as_str())
            .unwrap_or(&token.scopes)
            .to_string();
        let new_rt = d["refresh_token"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| rt_plain.to_string());
        Ok(Some(ProviderToken::with_refresh(
            access,
            new_rt,
            now_secs() + expires_in,
            scopes,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::types::ProviderConfig;
    use crate::providers::types::http_mock::MockApi;

    fn bb_at(base: &str) -> BitbucketProvider {
        BitbucketProvider::with_config(ProviderConfig {
            client_id: Some("bb-client-id".into()),
            instance_url: Some(base.into()),
            client_secret: Some("bb-client-secret".into()),
        })
    }

    #[test]
    fn metadata_and_device_flow_unsupported() {
        let bb = BitbucketProvider::new();
        assert_eq!(bb.provider(), Provider::Bitbucket);
        assert_eq!(Provider::Bitbucket.auth_method(), "web-oauth");
        assert!(Provider::Bitbucket.supports_web_oauth());
        assert_eq!(
            Provider::Bitbucket.default_instance_url(),
            "https://bitbucket.org"
        );
    }

    #[tokio::test]
    async fn device_flow_returns_unsupported() {
        let bb = BitbucketProvider::new();
        assert!(bb.device_flow_start().await.is_err());
    }

    #[tokio::test]
    async fn oauth_start_builds_expected_url_without_scope() {
        let bb = bb_at("https://bitbucket.org");
        let start = bb
            .oauth_start("http://localhost:17991/callback")
            .await
            .unwrap();
        assert!(
            start
                .auth_url
                .starts_with("https://bitbucket.org/site/oauth2/authorize?")
        );
        assert!(start.auth_url.contains("client_id=bb-client-id"));
        assert!(
            start
                .auth_url
                .contains("redirect_uri=http%3A%2F%2Flocalhost%3A17991%2Fcallback")
        );
        assert!(!start.auth_url.contains("code_challenge"));
        assert!(!start.auth_url.contains("scope="));
    }

    #[tokio::test]
    async fn custom_instance_url_does_not_use_embedded_secret() {
        let api = MockApi::start();
        let bb = BitbucketProvider::with_config(ProviderConfig {
            client_id: Some("bb-client-id".into()),
            instance_url: Some(api.base_url.clone()),
            client_secret: None,
        });
        let err = bb
            .oauth_exchange("auth-code", "", "http://localhost:17991/callback")
            .await
            .unwrap_err();
        assert!(matches!(err, ProviderError::AuthFailed(_)));
        assert!(api.requests().is_empty());
    }

    #[tokio::test]
    async fn oauth_exchange_and_refresh_handle_scope_and_rotation() {
        let api = MockApi::start();
        let bb = bb_at(&api.base_url);

        api.push(
            200,
            r#"{"access_token":"acc-1","refresh_token":"rt-1","expires_in":7200,"token_type":"bearer","scope":"account repository"}"#,
        );
        api.push(
            200,
            r#"{"username":"alice","account_id":"557058:abc","email":"alice@example.com"}"#,
        );

        let (tok, info) = bb
            .oauth_exchange("auth-code", "verifier", "http://localhost:17991/callback")
            .await
            .unwrap();
        assert_eq!(tok.access_token().expose_secret(), "acc-1");
        assert_eq!(tok.refresh_token().unwrap().expose_secret(), "rt-1");
        assert_eq!(tok.scopes, "account repository");
        assert_eq!(info.username, "alice");
        assert_eq!(info.provider, Provider::Bitbucket);

        let (method, path, body) = &api.requests()[0];
        assert_eq!(method, "POST");
        assert_eq!(path, "/site/oauth2/access_token");
        assert!(body.contains("grant_type=authorization_code"));
        assert!(body.contains("code=auth-code"));

        api.push(
            200,
            r#"{"access_token":"acc-2","refresh_token":"rt-2","expires_in":7200,"scope":"account repository repository:write"}"#,
        );
        let refreshed = bb.refresh_token(&tok).await.unwrap().unwrap();
        assert_eq!(refreshed.access_token().expose_secret(), "acc-2");
        assert_eq!(refreshed.refresh_token().unwrap().expose_secret(), "rt-2");
        assert_eq!(refreshed.scopes, "account repository repository:write");

        api.push(401, r#"{"error":"invalid_grant"}"#);
        let err = bb.refresh_token(&refreshed).await.unwrap_err();
        assert!(matches!(err, ProviderError::AuthFailed(_)));

        api.push(503, "unavailable");
        let err = bb.refresh_token(&refreshed).await.unwrap_err();
        assert!(matches!(err, ProviderError::Transient(_)));
    }

    #[tokio::test]
    async fn detect_vault_repos_walks_workspaces_and_probes_marker() {
        let api = MockApi::start();
        let bb = bb_at(&api.base_url);
        let tok = ProviderToken::with_refresh("acc-1", "rt-1", u64::MAX, "repository");

        api.push(200, r#"{"values":[{"workspace":{"slug":"ws-one"}}]}"#);
        api.push(
            200,
            r#"{"values":[
                {"slug":"vault-repo","full_name":"ws-one/vault-repo","is_private":true,"links":{"clone":[{"name":"https","href":"https://alice@bitbucket.org/ws-one/vault-repo.git"}]}},
                {"slug":"other-repo","full_name":"ws-one/other-repo","is_private":true,"links":{"clone":[{"name":"https","href":"https://alice@bitbucket.org/ws-one/other-repo.git"}]}}
            ]}"#,
        );
        // Marker probes race (JoinSet); pin each canned response to its
        // repo path so dispatch order cannot swap them.
        api.push_for(
            "/repositories/ws-one/vault-repo",
            200,
            r#"{"slug":"personal","vault_id":"v-123"}"#,
        );
        api.push_for("/repositories/ws-one/other-repo", 404, "not found");

        let found = bb.detect_vault_repos(&tok).await.unwrap();
        assert_eq!(api.requests()[0].1, "/2.0/user/workspaces?pagelen=50");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].full_name, "ws-one/vault-repo");
        assert_eq!(found[0].vault_slug.as_deref(), Some("personal"));
        assert_eq!(found[0].vault_id.as_deref(), Some("v-123"));
        assert_eq!(
            found[0].clone_url,
            "https://alice@bitbucket.org/ws-one/vault-repo.git"
        );
    }

    #[tokio::test]
    async fn create_private_repo_aborts_and_deletes_if_public() {
        let api = MockApi::start();
        let bb = bb_at(&api.base_url);
        let tok = ProviderToken::with_refresh("acc-1", "rt-1", u64::MAX, "repository");

        api.push(200, r#"{"values":[{"slug":"ws-one"}]}"#);
        api.push(
            200,
            r#"{"slug":"baluard-vault","full_name":"ws-one/baluard-vault","is_private":false,"links":{"clone":[{"name":"https","href":"https://bitbucket.org/ws-one/baluard-vault.git"}]}}"#,
        );
        api.push(204, "");

        let err = bb
            .create_private_repo(&tok, "baluard-vault")
            .await
            .unwrap_err();
        assert!(matches!(err, ProviderError::RepoPublic(_)));
        assert_eq!(api.requests()[2].0, "DELETE");
        assert_eq!(
            api.requests()[2].1,
            "/2.0/repositories/ws-one/baluard-vault"
        );
    }

    #[tokio::test]
    async fn create_private_repo_errors_cleanly_when_no_workspace() {
        let api = MockApi::start();
        let bb = bb_at(&api.base_url);
        let tok = ProviderToken::with_refresh("acc-1", "rt-1", u64::MAX, "repository");

        api.push(200, r#"{"values":[]}"#);
        let err = bb
            .create_private_repo(&tok, "baluard-vault")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no workspace"));
    }

    #[tokio::test]
    async fn deploy_keys_roundtrip_and_collaborators_unsupported() {
        let api = MockApi::start();
        let bb = bb_at(&api.base_url);
        let tok = ProviderToken::new("alice@example.com:api-tok", "");

        api.push(200, r#"{"id":42}"#);
        let id = bb
            .add_deploy_key(&tok, "ws", "repo", "baluard-contact", "ssh-ed25519 AAA")
            .await
            .unwrap();
        assert_eq!(id, 42);

        api.push(
            200,
            r#"{"values":[{"id":42,"label":"baluard-contact","key":"ssh-ed25519 AAA"}]}"#,
        );
        let keys = bb.list_deploy_keys(&tok, "ws", "repo").await.unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].title, "baluard-contact");
        assert!(keys[0].read_only);

        api.push(204, "");
        bb.remove_deploy_key(&tok, "ws", "repo", 42).await.unwrap();

        assert!(
            bb.add_collaborator(&tok, "ws", "repo", "bob", CollaboratorPermission::ReadOnly)
                .await
                .is_err()
        );
        assert!(
            bb.collaborator_status(&tok, "ws", "repo", "bob")
                .await
                .is_err()
        );
        assert!(
            bb.remove_collaborator(&tok, "ws", "repo", "bob")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn does_not_follow_redirects() {
        let api = MockApi::start();
        let bb = bb_at(&api.base_url);
        let tok = ProviderToken::with_refresh("acc-1", "rt-1", u64::MAX, "repository");

        api.push(302, "");
        let err = bb.validate_token(&tok).await.unwrap_err();
        assert!(matches!(err, ProviderError::TokenValidation(_)));
        assert_eq!(api.requests().len(), 1);
    }
}
