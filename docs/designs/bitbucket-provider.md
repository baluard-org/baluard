# Bitbucket Cloud provider

> Status: Draft (2026-11-27). Extends ADR 0088 (git providers multi-vault) and the ForgeProvider seams the GitHub, GitLab, and Codeberg providers already use. Research pass over current Atlassian docs and community answers, dated 2026-11-27. Peer-review pass folded same day; ship gated on the live checks below. Live-gate session 2026-12-06: gate one passed (strict redirect matching, fixed-port callback confirmed) and gate four's core rotation question answered (tokens rotate, old ones stay valid).

## Summary

Bitbucket Cloud joins Baluard as the fourth forge: OAuth authorization-code over a loopback redirect as the primary flow, a scoped Atlassian API token as the fallback, and the same detect / create / sync / share seams the other providers implement.

## What Bitbucket gives us in 2026

Primary flow is OAuth 2.0 three-legged (authorization code). Bitbucket supports three RFC-6749 grants plus a JWT exchange; there is no device flow, and PKCE is not documented anywhere (a 2023 Atlassian staff answer confirms it is missing, and no changelog entry adds it). The exchange requires Basic auth with the consumer's client_id and client_secret, so a shipped consumer secret rides in the app exactly like the existing `default_client_secret` slot.

Scopes are fixed on the consumer at registration. Bitbucket rejects the per-request `scope` parameter (it fails if the request names anything the consumer does not carry), so the setup docs must name the exact checkboxes instead of a runtime scope ask. Fresh as of late 2026: the token response renamed its field from `scopes` to `scope` (third-party integrations broke on the difference), so Phase A token parsing reads `scope`.

Access tokens live two hours. Refresh is the standard `grant_type=refresh_token` POST to `https://bitbucket.org/site/oauth2/access_token` with Basic consumer auth, so the existing `ProviderToken.expires_at` plus `ensure_valid_token` refresh path carries over unchanged. Live-verified 2026-12-06: the token response carries the field `scope` (singular — the rename third parties broke on), values in the new granular names (`account`, `email`, `repository`, `repository:write`, `repository:admin`, `repository:delete`, `team`), `expires_in` 7200, `token_type` Bearer. The auth-code JWT embeds the same grant as legacy-mapped names (`*:bitbucket-legacy`); parsers read the token response, not the code.

Consumers are registered per workspace. Fresh UI note (2026-12-06): Bitbucket renamed the feature from OAuth consumers to OAuth clients — the current path is workspace Settings, Apps and features, OAuth clients, Create OAuth client, with grant-type checkboxes (Authorization code and Refresh token on, Client credentials off) and the old this-is-a-private-consumer checkbox gone; every client now behaves as the old private consumer, so key and secret come straight from the form and the public-consumer question above is moot. The Atlassian support doc (Use OAuth on Bitbucket Cloud) still carries the old consumer names and lags the UI.

Loopback redirects: the native-app port-ignored convention is DEAD under the new OAuth clients. Live gate one 2026-12-06: `http://localhost:28161/callback` against a client registered with `http://localhost` is rejected with `unauthorized_client` / "redirect_uri is not registered for client"; a client registered with the exact URL `http://localhost:28161/callback` accepts the identical request. Redirect matching is strict, the documented append rule covers path suffixes only, never ports. The desktop flow therefore registers one exact callback on a fixed Baluard-owned loopback port (the MCP 17990 convention, e.g. 17991, env-overridable), sends that exact `redirect_uri`, and falls back to manual code paste when the port is taken. Omitting `redirect_uri` entirely redirects to the registered URL verbatim (documented; the client page's install URL relies on it) and is the paste-fallback's basis. The auth code is a JWT from `auth.atlassian.com`, aud-bound to the client, `redirectUri`-bound, 300-second single-use window, and the round-tripped `state` comes back untouched — the state check stays mandatory.

Git over HTTPS uses the literal username `x-token-auth` with the OAuth token as password. This differs from GitHub (token as username) and must be wired into the credential helper per provider.

App passwords are dead. Atlassian disabled new app passwords on 2025-09-09 and permanently disabled existing ones on 2026-06-09, so the fallback credential is a scoped Atlassian API token created at id.atlassian.com. It authenticates the REST API as Basic with the Atlassian account email and the token, and Atlassian's docs give the git-side username as `x-bitbucket-api-token-auth`, which a March 2026 thread confirms works where plain email fails. Verify both live before documenting.

Repository creation over the REST API has historically required the admin-grade scope (`repository:admin` under the coarse scope names) rather than plain write. Which of the current detailed scopes satisfies create and delete gets verified live against a real consumer.

REST surface that maps onto the existing trait: `https://api.bitbucket.org/2.0` with `GET /repositories/{workspace}` paginated by `pagelen`, marker reads via `GET /repositories/{ws}/{slug}/src/{branch}/.baluard` (404 when absent), creation via `POST /repositories/{ws}/{slug}` with `is_private: true` and `scm: git`, deletion via `DELETE /repositories/{ws}/{slug}`, and the authenticated account via `GET /2.0/user`. The personal workspace address comes from the user's uuid on that response.

## Design

`Provider::Bitbucket` joins the enum. `auth_method()` returns `web-oauth` and `supports_web_oauth()` returns true, mirroring the GitHub shape; the `device_flow_start` / `device_flow_poll` methods return the same unsupported error the Codeberg provider returns, and the UI branches on `auth_method()` exactly as it already does.

Auth: desktop opens the system browser to `https://bitbucket.org/site/oauth2/authorize?client_id=...&response_type=code&state=...` with the loopback listener on an ephemeral port, receives `?code=`, and exchanges it with Basic consumer auth. `state` carries the CSRF guard PKCE normally provides; the verifier slot stays empty unless the live check shows Bitbucket accepts an S256 challenge, in which case we send one anyway since it costs nothing. The `state` check is mandatory in this design precisely because there is no PKCE binding. Mobile mirrors whatever transport the GitHub web flow already uses per surface, since that seam exists. Tokens store with `expires_at` (7200s) and the refresh token; refresh happens through the shared runtime path.

Consumer credentials: `default_client_id` and `default_client_secret` for Bitbucket ship in the same slots the other providers use, with the Advanced Options override pattern unchanged. The callback registered on the consumer is `http://localhost`.

Repository detection: paginate the user's owned repositories (workspace walk via `/user/permissions/workspaces` then `/repositories/{ws}?role=owner`, or the direct permissions endpoint, chosen at implementation by which one a plain `repository` scope can read), probe `.baluard` per repo concurrently under the same bounded semaphore the Codeberg provider uses, and fill `vault_slug` / `vault_id` from the marker.

Creation and safety: resolve the personal workspace from `/2.0/user`, POST the private repo, adopt an existing same-name private repo on collision (GitHub pattern), and assert privacy after creation with the same public-repo cleanup guard and honest failure message when the token lacks the delete scope.

Sharing surfaces: deploy keys map to the Bitbucket deploy-keys endpoint (contact kits arm read-only keys); collaborator add/remove and status map to the repo user-permission endpoints, which address users by account id or uuid rather than username, so the trait's username-parameterized methods likely return the unsupported error loudly until an id lookup layer exists. If the permission API cannot express one of the seat operations the other forges support, the trait method returns the unsupported error loudly rather than faking success.

## Code-level gaps from the review pass

All verified against the current tree on 2026-11-27. The redirect host is hardcoded: `web_oauth_start` builds `http://127.0.0.1:{port}/callback` (baluard-runtime/src/providers.rs), but the consumer registers `http://localhost` and community evidence says 127.0.0.1 callbacks can be rejected, so the redirect host and path become per-provider with the listener still bound on loopback. Gate one 2026-12-06 sharpens that seam: the redirect BUILD is per-provider — GitHub, GitLab, and Codeberg keep the random-port shape, while Bitbucket sends one exact fixed-port URL that matches the consumer registration verbatim.

The Advanced Options override breaks refresh for secret-requiring providers: `ProviderInfo::config()` deliberately drops the client secret (baluard-core/src/providers/types.rs), so a user who registers their own consumer connects fine and then fails at the first two-hour refresh. GitLab and Codeberg never hit this because their refreshes need no secret. Either block the client_id override for Bitbucket (simpler) or move the secret into the keyring store.

Atlassian rotates the refresh token on every refresh (a new value comes back each time, the GCM-blocking changelog said as much), but live gate four 2026-12-06 found the old refresh token STILL VALID after repeated reuse, across three consecutive refreshes. Single-use burn-the-chain rotation does not happen, so the daemon-and-CLI refresh race cannot strand a session; the per-provider refresh lock drops from a ship-blocker to a hygiene item that avoids needless token churn. Whether Atlassian revokes the older token after a grace window is unverified — one dead-check retest after an hour should ride along with gate two.

Git credential plumbing assumes the username is `git` or comes from the URL userinfo (baluard-core/src/sync/credentials.rs), and Bitbucket clone URLs embed the account name. The credential resolver needs a per-provider username (`x-token-auth` for OAuth tokens, `x-bitbucket-api-token-auth` for API tokens) and must strip URL userinfo so the embedded name cannot win the match.

`split_owner_repo` matches providers exhaustively and needs a Bitbucket arm, `Provider` is matched in roughly ten places outside the providers module, and the collaborator endpoints address users by uuid rather than username. None are hard, all are loud at compile time except the credential and refresh items, which are the two real design changes.

Consent UX fact from the review: Bitbucket shows the consent screen on every authorization (consent is no longer remembered), and the screen reads broader than GitHub's because scopes are consumer-fixed, likely including an admin-grade repository scope. A workspace picker may also be needed since repos live in arbitrary workspace slugs; decide after the live checks whether the personal workspace default is enough.

## Live gates before ship

One (answered 2026-12-06): loopback callback — strict exact match, random ports rejected, a client registered with the exact fixed-port URL accepts the identical request; recorded in the loopback paragraph above. Two: create, delete, and deploy key against the minimal scope set, capture the consent screen, and confirm the project-field default on create. Three: a second Bitbucket account outside the registering workspace completes the flow and reaches its own repos. Four (core answered 2026-12-06): refresh rotates on every call but the old token survives reuse — the single-use burn the concurrency guard feared does not happen; remaining leg is a delayed-revocation dead-check about an hour later. Five: clone and push over HTTPS with `x-token-auth` against an API-returned clone URL, including the stripped-userinfo case. Six: PKCE S256 accepted and ignored, which upgrades the design to sending a challenge.

If gate two shows `repository:admin` is required for creation, the consent-screen wording decision happens before ship. If gate four shows single-use rotation without a safe lock, that fix lands first because it breaks sync, not just setup.

## Phases

Phase A, core: enum variant, `BitbucketProvider` (auth exchange, refresh with rotation handling, user, list, detect, marker, create, delete), mock-server unit tests, and the runtime manager registration. Core tests and `cargo test` only; no UI. Phase A can start now. Phases B through D stay gated on the live gates above passing against a real consumer.

Phase B, desktop: Settings provider card, loopback web-oauth transport, credential-helper wiring for `x-token-auth`, API-token fallback entry, and end-to-end desktop sync against a real Bitbucket workspace.

Phase C, mobile and CLI: parity with the GitHub surfaces on both, translation keys in all four locales, and CLI provider subcommand coverage.

Phase D, ship: real consumer registered and credentials shipped, docs.baluard.app provider page with the exact consumer checkbox recipe, placeholder-gate updates for the release checks, changelog, and the release verification steps.

## Open items to verify live during implementation

Covered by the live gates above; this section stays as the pointer to them.
