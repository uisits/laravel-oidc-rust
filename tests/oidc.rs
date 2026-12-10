use std::sync::{Arc, Mutex, OnceLock};

use laravel::auth::{Authenticatable, UserProvider};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_oidc_rust::{OidcAccounts, OidcServiceProvider, Profile, RequiredScopes, introspect};
use serde_json::json;

#[derive(Clone, Debug)]
struct User {
    id: u64,
    uin: String,
    netid: String,
    email: String,
    name: String,
    groups: Vec<String>,
    remember_token: Option<String>,
}

impl Authenticatable for User {
    type Id = u64;

    fn auth_id(&self) -> u64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        self.remember_token.as_deref()
    }
}

impl OidcAccounts for User {
    async fn upsert_oidc(profile: &Profile) -> laravel::Result<Self> {
        let directory = laravel::resolve::<Directory>().await?;
        let mut users = directory
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let id = users
            .iter()
            .find(|user| user.uin == profile.uin)
            .map(|user| user.id)
            .unwrap_or_else(|| users.iter().map(|user| user.id).max().unwrap_or(0) + 1);
        let user = User {
            id,
            uin: profile.uin.clone(),
            netid: profile.netid.to_lowercase(),
            email: profile.email.to_lowercase(),
            name: profile.name.clone(),
            groups: profile.groups.clone(),
            remember_token: None,
        };
        if let Some(existing) = users.iter_mut().find(|existing| existing.id == id) {
            *existing = user.clone();
        } else {
            users.push(user.clone());
        }
        Ok(user)
    }
}

#[derive(Clone, Default)]
struct Directory(Arc<Mutex<Vec<User>>>);

impl UserProvider for Directory {
    type User = User;

    async fn find(&self, id: &u64) -> laravel::Result<Option<User>> {
        Ok(self.locked().into_iter().find(|user| user.id == *id))
    }

    async fn find_for_login(&self, email: &str) -> laravel::Result<Option<User>> {
        Ok(self.locked().into_iter().find(|user| user.email == email))
    }

    async fn update_password(&self, _user: &User, _password: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }

    async fn update_remember_token(&self, user: &User, token: &str) -> laravel::Result<()> {
        if let Some(stored) = self
            .locked_mut()
            .iter_mut()
            .find(|stored| stored.id == user.id)
        {
            stored.remember_token = Some(token.to_owned());
        }
        Ok(())
    }
}

impl Directory {
    fn locked(&self) -> Vec<User> {
        self.0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    fn locked_mut(&self) -> std::sync::MutexGuard<'_, Vec<User>> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }
}

async fn who(auth: laravel::auth::Auth<User>) -> String {
    match auth.user().await {
        Ok(Some(user)) => format!(
            "{}|{}|{}|{}|{}",
            user.email,
            user.netid,
            user.uin,
            user.name,
            user.groups.join(",")
        ),
        _ => "guest".to_owned(),
    }
}

async fn count() -> String {
    laravel::resolve::<Directory>()
        .await
        .map(|directory| directory.locked().len().to_string())
        .unwrap_or_else(|_| "missing".to_owned())
}

async fn probe() -> &'static str {
    "ok"
}

fn configure() -> ApplicationBuilder {
    laravel::Application::configure()
        .with_providers(|providers| {
            providers.add(OidcServiceProvider::<User>::new());
        })
        .with_services(|services| {
            services.singleton(async |_| Ok(Directory::default()));
        })
        .with_auth(|auth, _| {
            auth.session::<Directory>();
            auth.discover(env!("CARGO_CRATE_NAME"));
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/who", who);
                route.get("/count", count);
                route
                    .get("/probe", probe)
                    .middleware(introspect(RequiredScopes::new(Vec::<String>::new())));
                route
                    .get("/probe-openid", probe)
                    .middleware(introspect(RequiredScopes::new(["openid"])));
            });
        })
}

fn create() -> Application {
    configure().for_testing(env!("CARGO_MANIFEST_DIR")).create()
}

fn campus(name: &str) -> Vec<(String, String)> {
    let prefix = name.to_ascii_uppercase();
    [
        "OIDC_CONFIG_URL",
        "OIDC_CLIENT_ID",
        "OIDC_SECRET_ID",
        "OIDC_AUTH_URL",
        "OIDC_TOKEN_URL",
        "OIDC_USER_URL",
        "OIDC_LOGOUT_URL",
        "INTROSPECT_URL",
        "INTROSPECT_CLIENT_ID",
        "INTROSPECT_CLIENT_SECRET",
    ]
    .into_iter()
    .map(|suffix| {
        let key = format!("{prefix}_{suffix}");
        let value = match suffix {
            "OIDC_CONFIG_URL" => format!("https://{name}.test/.well-known/openid-configuration"),
            "OIDC_CLIENT_ID" => format!("test-{name}-client-id"),
            "OIDC_SECRET_ID" => format!("test-{name}-secret"),
            "OIDC_AUTH_URL" => format!("https://{name}.test/oidc/authorize"),
            "OIDC_TOKEN_URL" => format!("https://{name}.test/oidc/token"),
            "OIDC_USER_URL" => format!("https://{name}.test/oidc/userinfo"),
            "OIDC_LOGOUT_URL" => format!("https://{name}.test/oidc/logout"),
            "INTROSPECT_URL" => format!("https://{name}.test/oidc/introspect"),
            "INTROSPECT_CLIENT_ID" => format!("test-{name}-introspect"),
            "INTROSPECT_CLIENT_SECRET" => format!("test-{name}-introspect-secret"),
            _ => String::new(),
        };
        (key, value)
    })
    .collect()
}

fn idp(tri_campus: bool) -> Vec<(String, String)> {
    let mut vars = vec![
        ("APP_URL".to_owned(), "http://localhost:8000".to_owned()),
        ("APP_DEBUG".to_owned(), "true".to_owned()),
        ("TRI_CAMPUS_PROVIDER".to_owned(), tri_campus.to_string()),
    ];
    for name in ["uis", "uic", "uiuc"] {
        vars.extend(campus(name));
    }
    vars
}

fn app_with(tri_campus: bool) -> Application {
    configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(idp(tri_campus))
        .create()
}

fn callback_app() -> Application {
    let mut vars = idp(false);
    vars.push(("OIDC_REDIRECT_TO".to_owned(), "/who".to_owned()));
    configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(vars)
        .create()
}

fn uis_app() -> Application {
    app_with(false)
}

fn campuses_app() -> Application {
    app_with(true)
}

fn query_param(url: &str, name: &str) -> String {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

fn uis_userinfo() -> serde_json::Value {
    json!({
        "uisedu_uin": "123456789",
        "preferred_username": "jdoe",
        "given_name": "John",
        "family_name": "Doe",
        "preferred_first_name": "Johnny",
        "email": "Jdoe@uis.edu",
        "uisedu_is_member_of": ["test-group"]
    })
}

#[laravel::test(app = create)]
async fn the_campus_chooser_renders_without_credentials(app: Application) {
    app.get("/login")
        .await
        .assert_ok()
        .assert_see("Choose a campus to login")
        .assert_see("University of Illinois Springfield")
        .assert_see("University of Illinois Chicago")
        .assert_see("University of Illinois Urbana-Champaign")
        .assert_see("UIS ITS Apps");

    app.get("/tri-campus-discovery")
        .await
        .assert_ok()
        .assert_see("Choose a campus to login");

    app.get("/vendor/laravel-oidc/shibboleth-oidc.css")
        .await
        .assert_ok();
    app.get("/vendor/laravel-oidc/illinois-system-logo.svg")
        .await
        .assert_ok();
}

#[laravel::test(app = uis_app)]
async fn a_single_campus_login_redirects_to_uis(app: Application) {
    let response = app.get("/login").await;
    response
        .assert_redirect_contains("https://uis.test/oidc/authorize")
        .assert_redirect_contains("code_challenge_method=S256")
        .assert_session_has("oidc.campus", "uis")
        .assert_session_present("state")
        .assert_session_present("code_verifier");

    let location = response.header("location").unwrap();
    assert_eq!(query_param(location, "client_id"), "test-uis-client-id");
    assert_eq!(
        query_param(location, "redirect_uri"),
        "http://localhost:8000/auth/callback"
    );
    assert!(query_param(location, "scope").contains("offline_access"));
    assert!(!query_param(location, "nonce").is_empty());
    response.assert_session_present("nonce");
}

#[laravel::test(app = uis_app)]
async fn an_inertia_login_uses_the_external_redirect(app: Application) {
    let response = app.get("/login").header("x-inertia", "true").await;
    response.assert_status(409);
    let location = response
        .header("x-inertia-location")
        .or_else(|| response.header("X-Inertia-Location"))
        .unwrap_or("");
    assert!(
        location.contains("https://uis.test/oidc/authorize"),
        "inertia location was {location}"
    );
}

#[laravel::test(app = campuses_app)]
async fn choosing_a_campus_starts_that_provider(app: Application) {
    app.post("/tri-campus-discovery")
        .from("/tri-campus-discovery")
        .form([("campus", "uic")])
        .await
        .assert_redirect_contains("https://uic.test/oidc/authorize")
        .assert_session_has("oidc.campus", "uic");
}

#[laravel::test(app = campuses_app)]
async fn an_unknown_campus_is_rejected(app: Application) {
    app.post("/tri-campus-discovery")
        .from("/tri-campus-discovery")
        .form([("campus", "nope")])
        .await
        .assert_redirect_back_with_errors(&["campus"]);
}

#[laravel::test(app = callback_app)]
async fn the_callback_logs_the_user_in_once(app: Application) {
    let login = app.get("/login").await;
    login.assert_redirect_contains("https://uis.test/oidc/authorize");
    let location = login.header("location").unwrap();
    let state = query_param(location, "state");
    let http = fake_uis(&id_token(
        "https://uis.test",
        "test-uis-client-id",
        &query_param(location, "nonce"),
    ));

    let signed_in = app
        .get(&format!("/auth/callback?code=test-code&state={state}"))
        .with_cookies_from(&login)
        .await;
    signed_in.assert_redirect_to("/who");
    app.get("/who")
        .with_cookies_from(&signed_in)
        .await
        .assert_ok()
        .assert_see("jdoe@uis.edu|jdoe|123456789|John Doe|test-group");

    http.assert_sent(|request| {
        request.url().contains("https://uis.test/oidc/token")
            && request
                .header("authorization")
                .unwrap_or("")
                .starts_with("Basic ")
            && request
                .body()
                .windows(b"code_verifier=".len())
                .any(|window| window == b"code_verifier=")
    });
    drop(http);

    let again = app.get("/login").with_cookies_from(&signed_in).await;
    let location = again.header("location").unwrap();
    let state = query_param(location, "state");
    let _http = fake_uis(&id_token(
        "https://uis.test",
        "test-uis-client-id",
        &query_param(location, "nonce"),
    ));
    app.get(&format!("/auth/callback?code=test-code&state={state}"))
        .with_cookies_from(&again)
        .await
        .assert_redirect_to("/who");
    app.get("/count")
        .with_cookies_from(&signed_in)
        .await
        .assert_see("1");
}

#[laravel::test(app = uis_app)]
async fn callback_without_a_campus_fails(app: Application) {
    app.get("/auth/callback?code=test-code&state=state")
        .await
        .assert_status(500);
}

#[laravel::test(app = uis_app)]
async fn callback_with_the_wrong_state_is_forbidden(app: Application) {
    let login = app.get("/login").await;
    app.get("/auth/callback?code=test-code&state=not-the-state")
        .with_cookies_from(&login)
        .await
        .assert_forbidden();
}

#[laravel::test(app = campuses_app)]
async fn introspection_checks_the_bearer_token(app: Application) {
    let http = client::fake().with(
        "https://uis.test/oidc/introspect",
        json!({ "active": true, "scope": "openid profile" }),
    );

    app.get("/probe")
        .await
        .assert_forbidden()
        .assert_json(json!({ "message": "Authorization Header not found!" }));

    app.get("/probe")
        .header("authorization", "Bearer ")
        .await
        .assert_unauthorized()
        .assert_json(json!({ "message": "Token not set!" }));

    app.get("/probe")
        .header("authorization", "Bearer secret-token")
        .await
        .assert_status(500);

    let choice = app
        .post("/tri-campus-discovery")
        .form([("campus", "uis")])
        .await;
    choice.assert_redirect_contains("https://uis.test/oidc/authorize");

    app.get("/probe")
        .header("authorization", "Bearer secret-token")
        .with_cookies_from(&choice)
        .await
        .assert_ok()
        .assert_see("ok");

    http.assert_sent(|request| {
        request.url().contains("/introspect")
            && request.header("authorization").is_none()
            && request
                .body()
                .windows(b"secret-token".len())
                .any(|window| window == b"secret-token")
    });
}

#[laravel::test(app = campuses_app)]
async fn an_inactive_token_is_rejected(app: Application) {
    let _http = client::fake().with(
        "https://uis.test/oidc/introspect",
        json!({ "active": false }),
    );
    let choice = app
        .post("/tri-campus-discovery")
        .form([("campus", "uis")])
        .await;

    app.get("/probe")
        .header("authorization", "Bearer secret-token")
        .with_cookies_from(&choice)
        .await
        .assert_unauthorized()
        .assert_json(json!({ "message": "Invalid Token!" }));
}

#[laravel::test(app = campuses_app)]
async fn a_missing_scope_is_rejected(app: Application) {
    let _http = client::fake().with(
        "https://uis.test/oidc/introspect",
        json!({ "active": true, "scope": "profile" }),
    );
    let choice = app
        .post("/tri-campus-discovery")
        .form([("campus", "uis")])
        .await;

    app.get("/probe-openid")
        .header("authorization", "Bearer secret-token")
        .with_cookies_from(&choice)
        .await
        .assert_unauthorized()
        .assert_json(json!({ "message": "Missing scopes openid" }));
}

#[laravel::test(app = callback_app)]
async fn logout_sends_the_browser_to_the_provider(app: Application) {
    let login = app.get("/login").await;
    let location = login.header("location").unwrap();
    let state = query_param(location, "state");
    let token = id_token(
        "https://uis.test",
        "test-uis-client-id",
        &query_param(location, "nonce"),
    );
    let _http = fake_uis(&token);

    let callback = app
        .get(&format!("/auth/callback?code=test-code&state={state}"))
        .with_cookies_from(&login)
        .await;
    callback.assert_redirect_to("/who");

    let logout = app.get("/logout").with_cookies_from(&callback).await;
    logout.assert_redirect_contains("https://uis.test/oidc/logout");
    let location = logout.header("location").unwrap();
    assert_eq!(
        query_param(location, "post_logout_redirect_uri"),
        "http://localhost:8000/who"
    );
    assert_eq!(query_param(location, "id_token_hint"), token);
}

#[laravel::test(app = callback_app)]
async fn a_mismatched_id_token_does_not_log_the_user_in(app: Application) {
    let login = app.get("/login").await;
    let location = login.header("location").unwrap();
    let state = query_param(location, "state");
    let _http = fake_uis(&id_token(
        "https://uis.test",
        "test-uis-client-id",
        "not-the-session-nonce",
    ));

    app.get(&format!("/auth/callback?code=test-code&state={state}"))
        .with_cookies_from(&login)
        .await
        .assert_unauthorized();
    app.get("/count").await.assert_see("0");
}

fn app_without_config() -> Application {
    let vars = idp(false)
        .into_iter()
        .filter(|(key, _)| key != "UIS_OIDC_CONFIG_URL")
        .collect::<Vec<_>>();
    configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(vars)
        .create()
}

#[laravel::test(app = app_without_config)]
async fn login_fails_without_an_openid_configuration_url(app: Application) {
    let login = app.get("/login").await;
    let state = query_param(login.header("location").unwrap(), "state");
    let _http = client::fake().with(
        "https://uis.test/oidc/token",
        json!({
            "access_token": "access-token",
            "id_token": "not-a-jwt",
        }),
    );

    app.get(&format!("/auth/callback?code=test-code&state={state}"))
        .with_cookies_from(&login)
        .await
        .assert_status(500);
}

#[laravel::test(app = uis_app)]
async fn single_campus_mode_does_not_start_another_campus(app: Application) {
    app.get("/tri-campus-discovery").await.assert_not_found();

    for campus in ["uis", "uic", "uiuc"] {
        let response = app
            .post("/tri-campus-discovery")
            .from("/login")
            .form([("campus", campus)])
            .await;
        response.assert_not_found();
        let location = response.header("location").unwrap_or("");
        assert!(
            !location.contains("uic.test") && !location.contains("uiuc.test"),
            "{location}"
        );
    }
}

#[laravel::test(app = uis_app)]
async fn logout_without_a_user_is_unauthorized(app: Application) {
    let login = app.get("/login").await;
    login.assert_session_has("oidc.campus", "uis");
    app.get("/logout")
        .with_cookies_from(&login)
        .await
        .assert_unauthorized();
}

fn fake_uis(token: &str) -> laravel::http::client::HttpFake {
    client::fake()
        .with(
            "https://uis.test/oidc/token",
            json!({
                "access_token": "access-token",
                "refresh_token": "refresh-token",
                "id_token": token,
                "expires_in": 3600,
                "scope": "openid profile email"
            }),
        )
        .with("https://uis.test/oidc/userinfo", uis_userinfo())
        .with(
            "https://uis.test/.well-known/openid-configuration",
            json!({
                "issuer": "https://uis.test",
                "jwks_uri": "https://uis.test/oidc/jwks"
            }),
        )
        .with("https://uis.test/oidc/jwks", signing_key().jwks.clone())
}

fn id_token(issuer: &str, audience: &str, nonce: &str) -> String {
    #[derive(serde::Serialize)]
    struct Claims<'a> {
        iss: &'a str,
        aud: &'a str,
        exp: u64,
        iat: u64,
        nonce: &'a str,
    }

    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some("test-key".into());
    jsonwebtoken::encode(
        &header,
        &Claims {
            iss: issuer,
            aud: audience,
            exp: jsonwebtoken::get_current_timestamp() + 3600,
            iat: jsonwebtoken::get_current_timestamp(),
            nonce,
        },
        &signing_key().encoding,
    )
    .expect("sign id token")
}

struct SigningKey {
    encoding: jsonwebtoken::EncodingKey,
    jwks: serde_json::Value,
}

fn signing_key() -> &'static SigningKey {
    static KEY: OnceLock<SigningKey> = OnceLock::new();
    KEY.get_or_init(|| {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use rsa::RsaPrivateKey;
        use rsa::pkcs8::{EncodePrivateKey, LineEnding};
        use rsa::traits::PublicKeyParts;

        let mut rng = rand::thread_rng();
        let private = RsaPrivateKey::new(&mut rng, 2048).expect("rsa key");
        let pem = private
            .to_pkcs8_pem(LineEnding::LF)
            .expect("pem")
            .to_string();
        SigningKey {
            encoding: jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes())
                .expect("encoding key"),
            jwks: json!({
                "keys": [{
                    "kty": "RSA",
                    "kid": "test-key",
                    "use": "sig",
                    "alg": "RS256",
                    "n": URL_SAFE_NO_PAD.encode(private.n().to_bytes_be()),
                    "e": URL_SAFE_NO_PAD.encode(private.e().to_bytes_be()),
                }]
            }),
        }
    })
}
