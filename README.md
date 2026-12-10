# laravel-oidc-rust

Shibboleth OIDC login for University of Illinois Springfield, Chicago, and Urbana-Champaign, ported from `uisits/laravel-oidc` to [Laravel for Rust](https://laravel.com/rust/docs/packages).

The package registers the login routes, the campus chooser, the user-column migration, and `oidc:install`. Settings come from the environment. Nothing is published into the application.

The browser contract matches the PHP package:

| Method | Path | Name | What it does |
| --- | --- | --- | --- |
| `GET` | `/login` | `login` | Campus chooser, or a redirect straight to UIS |
| `GET` | `/auth/callback` | `callback` | Exchanges the code, checks the ID token, and logs the user in |
| `GET` | `/logout` | `logout` | Clears the local session, then redirects to the campus logout URL |
| `GET` | `/tri-campus-discovery` | | Same chooser as `/login` |
| `POST` | `/tri-campus-discovery` | | Stores the chosen campus and starts that provider |

All five routes sit on the `web` group, so they use the session and CSRF middleware. Guests sent through the auth middleware land on `/login` because that route is the package login page.

`/login` shows the campus chooser when `TRI_CAMPUS_PROVIDER` is `true` (the default). Set it to `false` to send every login straight to UIS. While that is off, `GET` and `POST /tri-campus-discovery` answer 404 and do not start UIC or UIUC.

## Requirements

- A Laravel for Rust application on `laravel-rust` 0.2 with the `database` feature.
- `APP_URL` set to the public origin of the app. The callback and logout redirects are built from it.
- A user model that implements `Authenticatable` and `OidcAccounts`.
- A client registration at each campus you turn on. Register this redirect URI, and the post-logout URL from `OIDC_REDIRECT_TO`:

```text
{APP_URL}/auth/callback
```

Leave a campus unset until that campus issues a client. The chooser still renders without credentials. Starting a campus that has no `*_OIDC_CLIENT_ID` returns 500.

## Install

From the application:

```shell
cargo add --path ../laravel-oidc-rust
```

Register the provider and point the session guard at this crate. `User` is the application's user type:

```rust
use laravel_oidc_rust::OidcServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(OidcServiceProvider::<User>::new());
    })
    .with_auth(|auth, _| {
        auth.session::<model::Users<User>>();
        auth.discover("laravel_oidc_rust");
    })
```

`auth.discover("laravel_oidc_rust")` is what sends an unauthenticated request to `/login`.

Add the user columns, then print the environment checklist:

```shell
laravel migrate
laravel oidc:install
```

## User accounts

The callback does not know the application's `User` type. Implement `OidcAccounts` and look the account up by `profile.uin`. A second login for the same UIN updates that row.

```rust
impl laravel_oidc_rust::OidcAccounts for User {
    async fn upsert_oidc(profile: &laravel_oidc_rust::Profile) -> laravel::Result<Self> {
        let email = profile.email.to_lowercase();
        let netid = profile.netid.to_lowercase();
        let preferred = profile.preferred_first_name.clone().unwrap_or_default();
        let password = format!("{}{}", profile.uin, laravel::now());

        User::update_or_create(
            User::uin.eq(profile.uin.clone()),
            create!(User {
                name: profile.name.clone(),
                email,
                password,
                netid,
                first_name: profile.first_name.clone(),
                last_name: profile.last_name.clone(),
                preferred_first_name: preferred,
                uin: profile.uin.clone(),
                access_token: profile.access_token.clone(),
                id_token: profile.id_token.clone(),
                refresh_token: profile.refresh_token.clone(),
                groups: Some(laravel::db::Json(profile.groups.clone())),
                ..
            }),
        )
        .await
    }
}

impl User {
    pub fn is_member_of(&self, group: &str) -> bool {
        self.groups
            .as_ref()
            .is_some_and(|groups| groups.iter().any(|name| name == group))
    }
}
```

Lowercase `email` and `netid` before storing. The provider sends them as-is. `groups` is the campus group claim and may be empty. `is_member_of` is application code; this crate does not ship a roles library.

Skip-serialize `access_token`, `id_token`, and `refresh_token` on the user model so a JSON response does not send them to the browser. They are stored in plaintext, matching the PHP package.

`laravel migrate` adds these nullable columns to `users`:

| Column | Type | Notes |
| --- | --- | --- |
| `first_name` | string, 100 | `given_name` |
| `last_name` | string, 100 | `family_name` |
| `preferred_first_name` | string, 100 | UIS only; empty for UIC and UIUC |
| `netid` | string, 20, unique | `preferred_username`, stored lowercase |
| `uin` | string, 9, unique | Lookup key for `upsert_oidc` |
| `access_token` | long text | Plaintext |
| `id_token` | long text | Plaintext |
| `refresh_token` | long text | Plaintext; absent when the provider omits it |
| `groups` | json | Campus group names |

## Environment

Names match `uisits/laravel-oidc`. A blank or whitespace-only URL, client id, or scope list is treated as unset. `PREFIX_OIDC_SECRET_ID` defaults to an empty string and is still sent on the token request. `oidc:install` prints every name.

### Package

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRI_CAMPUS_PROVIDER` | `true` | `true` shows the chooser. `false` sends `/login` to UIS and makes `/tri-campus-discovery` return 404. |
| `OIDC_REDIRECT_TO` | `/` | Where the browser goes after a successful callback. A path is resolved with `APP_URL`. An `http://` or `https://` URL is used as written. Logout sends the same value as `post_logout_redirect_uri`. |
| `APP_URL` | | Public origin. The authorize `redirect_uri` is `{APP_URL}/auth/callback`. |

### Each campus

Replace `PREFIX` with `UIS`, `UIC`, or `UIUC`. The three campuses use the same keys.

| Variable | Required for | Meaning |
| --- | --- | --- |
| `PREFIX_OIDC_CLIENT_ID` | Any call to that campus | OAuth client id. Missing this returns 500 before a redirect is built. |
| `PREFIX_OIDC_SECRET_ID` | Token exchange | Client secret. Defaults to empty, which is sent as-is. The secret may be blank; the client id may not. |
| `PREFIX_OIDC_AUTH_URL` | Login | Authorization endpoint. |
| `PREFIX_OIDC_TOKEN_URL` | Callback and refresh | Token endpoint. |
| `PREFIX_OIDC_USER_URL` | Callback | Userinfo endpoint. |
| `PREFIX_OIDC_CONFIG_URL` | Callback | OpenID discovery document. Login fetches `issuer` and `jwks_uri` from it. |
| `PREFIX_OIDC_LOGOUT_URL` | Logout | RP-initiated logout endpoint. |
| `PREFIX_OIDC_SCOPES` | Login | Space-separated scope override. Unset uses the default below. |
| `PREFIX_INTROSPECT_URL` | Introspection middleware | Token introspection endpoint. |
| `PREFIX_INTROSPECT_CLIENT_ID` | Introspection middleware | Client id for the introspection POST. |
| `PREFIX_INTROSPECT_CLIENT_SECRET` | Introspection middleware | Client secret for the introspection POST. |

Default scopes when `PREFIX_OIDC_SCOPES` is unset:

| Campus | Scopes |
| --- | --- |
| UIS | `openid profile email address phone offline_access` |
| UIC | `openid profile email` |
| UIUC | `openid profile email` |

UIS-only example. Tri-campus stays off, so UIC and UIUC variables can stay empty:

```dotenv
APP_URL=https://apps.example.uis.edu
TRI_CAMPUS_PROVIDER=false
OIDC_REDIRECT_TO=/dashboard

UIS_OIDC_CONFIG_URL=https://login.uis.edu/.well-known/openid-configuration
UIS_OIDC_CLIENT_ID=
UIS_OIDC_SECRET_ID=
UIS_OIDC_AUTH_URL=
UIS_OIDC_TOKEN_URL=
UIS_OIDC_USER_URL=
UIS_OIDC_LOGOUT_URL=

UIS_INTROSPECT_URL=
UIS_INTROSPECT_CLIENT_ID=
UIS_INTROSPECT_CLIENT_SECRET=
```

Fill the URL and client values the campus gives you. Add `UIS_OIDC_SCOPES` only when the default list is wrong. For the chooser, set `TRI_CAMPUS_PROVIDER=true` and repeat the block with the `UIC_` and `UIUC_` prefixes.

The same sections are available in code as `OidcConfig`, `UisOidc`, `UicOidc`, and `UiucOidc`:

```rust
let uis = laravel::config().section::<laravel_oidc_rust::UisOidc>();
```

## Login

`GET /login` with tri-campus mode on renders the chooser. The page posts `campus` (`uis`, `uic`, or `uiuc`) to `POST /tri-campus-discovery`. Any other value redirects back with a validation error on `campus`. The session then stores `oidc.campus`, and the browser is sent to that campus.

`GET /login` with tri-campus mode off stores `oidc.campus=uis` and redirects to UIS immediately. `GET` and `POST /tri-campus-discovery` return 404 in that mode, including a post of `uis`.

The authorize URL is the authorization-code flow with PKCE S256. The query is `client_id`, `redirect_uri`, `scope`, `response_type=code`, `state`, `nonce`, `code_challenge`, and `code_challenge_method=S256`. `state`, `nonce`, and `code_verifier` are written to the session and consumed once on the callback.

An Inertia request (`X-Inertia` header) that is leaving the origin gets `409` with `X-Inertia-Location` set to the provider URL. A normal browser request gets a `302`.

The chooser is `laravel-oidc::tri-campus`. Override it by placing a template at:

```text
resources/views/vendor/laravel-oidc/tri-campus.html
```

The template receives `app_name` from the application config. The bundled page posts to `/tri-campus-discovery`, includes the CSRF field, and links these assets:

- `/vendor/laravel-oidc/shibboleth-oidc.css`
- `/vendor/laravel-oidc/illinois-system-logo.svg`

The bundled copy says "UIS ITS Apps". Change that text in the override.

## Callback

`GET /auth/callback` reads `code`, `state`, and `error` from the query. It uses the campus already stored in the session.

1. `state` must match the session value. A mismatch is 403. The session value is removed either way.
2. An `error` query parameter from the provider is returned as 502.
3. A missing `code` is 400. A missing `code_verifier` or `nonce` is 400.
4. The code is posted to the token URL as `grant_type=authorization_code`, with `client_id`, `client_secret`, `redirect_uri`, `code`, and `code_verifier`. The same client id and secret are also sent as HTTP Basic.
5. The ID token is checked against `PREFIX_OIDC_CONFIG_URL`. See [ID token checks](#id-token-checks).
6. Userinfo is loaded with the access token.
7. `U::upsert_oidc` runs, `Auth::login` runs, and the browser goes to `OIDC_REDIRECT_TO`.
8. The raw ID token is stored in the session as `oidc.id_token` for logout.

A callback with no `oidc.campus` in the session is 500.

### Profile claims

`Profile` is what `upsert_oidc` receives. Required userinfo claims that are missing fail the callback.

| Field | UIS claim | UIC claim | UIUC claim |
| --- | --- | --- | --- |
| `uin` | `uisedu_uin` | `itrust_uin` | `itrust_uin` |
| `netid` | `preferred_username` | `preferred_username` | `preferred_username` |
| `first_name` | `given_name` | `given_name` | `given_name` |
| `last_name` | `family_name` | `family_name` | `family_name` |
| `preferred_first_name` | `preferred_first_name` | not mapped | not mapped |
| `email` | `email` | `email` | `email` |
| `groups` | `uisedu_is_member_of` | `is_member_of` | `uiucedu_is_member_of` |
| `name` | `given_name` and `family_name` joined | same | same |

`groups` accepts a JSON array or a single string. Blank entries are dropped. `campus` is the `Campus` enum (`Uis`, `Uic`, `Uiuc`). `raw` is the userinfo JSON. `access_token`, `id_token`, `refresh_token`, `expires_in`, and `scopes` come from the token response.

### Session keys

| Key | Written | Removed |
| --- | --- | --- |
| `oidc.campus` | Login or campus POST | Kept for logout and introspection |
| `state` | Authorize redirect | Callback |
| `nonce` | Authorize redirect | Callback, after the ID token check |
| `code_verifier` | Authorize redirect | Callback, when the code is exchanged |
| `oidc.id_token` | Callback | Read at logout |

## Logout

`GET /logout` requires a logged-in user and a non-empty `oidc.id_token` in the session. The campus still comes from `oidc.campus`.

The local session is cleared, then the browser is sent to `PREFIX_OIDC_LOGOUT_URL` with:

| Query | Value |
| --- | --- |
| `id_token_hint` | Session `oidc.id_token` |
| `post_logout_redirect_uri` | `OIDC_REDIRECT_TO`, made absolute with `APP_URL` when it is a path |

Logout with no authenticated user is 401. A failed local logout is 500. Register `post_logout_redirect_uri` with the campus if that campus requires an allow-list.

## Token introspection

`introspect` checks a bearer token against the campus introspection endpoint. Put it on a `web` route so the session can supply `oidc.campus`. The campus is the one chosen at login, not a value from the token.

```rust
route
    .get("/api/me", me)
    .middleware(laravel_oidc_rust::introspect(
        laravel_oidc_rust::RequiredScopes::new(["openid"]),
    ));
```

`RequiredScopes::new([])` checks that the token is active and does not check scopes. A missing scope is reported as `Missing scopes openid,profile` (comma-separated, no spaces).

The middleware POSTs `token`, `client_id`, and `client_secret` to `PREFIX_INTROSPECT_URL`. It uses the introspect client id and secret, not `PREFIX_OIDC_CLIENT_ID`. `active: true` is required. The `scope` string on the response is split on whitespace.

| Condition | Status | Body |
| --- | --- | --- |
| No `Authorization` header | 403 | `{ "message": "Authorization Header not found!" }` |
| Header present, bearer empty | 401 | `{ "message": "Token not set!" }` |
| No `oidc.campus`, or a campus this crate does not know | 500 | `OidcError` |
| Introspect URL or credentials unset | 500 | `OidcError` |
| `active` is false or missing | 401 | `{ "message": "Invalid Token!" }` |
| A required scope is absent | 401 | `{ "message": "Missing scopes …" }` |

## Refreshing a token

The callback does not refresh tokens. Call `Driver::refresh` when the application still has the refresh token from `Profile`. The grant is `refresh_token`, sent with HTTP Basic and the form body.

```rust
async fn refresh_uis(
    oidc: laravel::container::Inject<laravel_oidc_rust::Oidc>,
    user: User,
) -> laravel::Result<laravel_oidc_rust::RefreshedToken> {
    let refresh_token = user.refresh_token.clone().unwrap_or_default();
    oidc.driver("uis")?.refresh(&refresh_token).await
}
```

`driver` accepts `"uis"`, `"uic"`, or `"uiuc"`. `RefreshedToken` carries `access_token`, `refresh_token` (when the provider rotates it), `expires_in`, and `scopes`. Persist the new values yourself; this call does not write the user row.

`Oidc` is a singleton. `driver`, `tri_campus`, and `redirect_to` read configuration when they run, not when the singleton is created.

## ID token checks

On the callback, the crate loads `PREFIX_OIDC_CONFIG_URL` and reads `issuer`. Keys come from `jwks_uri`, or from a `keys` array on that document when `jwks_uri` is absent. The token header `jku` is ignored.

The signature must be RS256, RS384, or RS512. HMAC algorithms are rejected. The check requires `exp`, `iss`, and `aud`. `iss` must equal the discovery `issuer`. `aud` must contain `PREFIX_OIDC_CLIENT_ID`. `nonce` must equal the session nonce from the authorize redirect. A failed check is 401 and does not call `upsert_oidc`.

## Errors

These are the `OidcError` variants the HTTP flow returns. Introspection's 401 and 403 JSON bodies are listed in the table above and are not this enum.

| Condition | Status | Message |
| --- | --- | --- |
| Session has no `oidc.campus` | 500 | Campus not set |
| Session campus is not `uis`, `uic`, or `uiuc` | 500 | Campus not set! |
| A URL or userinfo claim the step needs is empty | 500 | The missing name |
| `client_id` is missing | 500 | Missing required configuration keys [client_id] |
| `state` does not match | 403 | Invalid state |
| Callback has no `code` | 400 | Authorization code not set |
| Session has no `code_verifier` | 400 | Code verifier not set |
| Session has no `nonce` | 400 | Nonce not set |
| ID token missing or rejected | 401 | The specific check that failed |
| Logout with no logged-in user | 401 | Unauthenticated. |
| Local logout failed | 500 | User logout failed! |
| `Oidc::driver` was given an unknown campus | 422 | Invalid Campus Selection |
| Provider HTTP call failed, or the body was not usable JSON | 502 | The provider error or status |

The campus form does not use the 422 variant. An unknown radio value fails validation and redirects back with an error on `campus`.

## What this crate does not do

It does not install a permissions package, publish views into the app, or talk to a live identity provider in tests. Campus groups are stored on the user so a policy can call `is_member_of`. Authorization after login is the application's job.
