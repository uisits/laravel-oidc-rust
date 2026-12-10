use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::http::client::{self, Response as ClientResponse};
use laravel::session::Session;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::{UicOidc, UisOidc, UiucOidc};
use crate::errors::OidcError;

const UIS_SCOPES: &[&str] = &[
    "openid",
    "profile",
    "email",
    "address",
    "phone",
    "offline_access",
];
const OTHER_SCOPES: &[&str] = &["openid", "profile", "email"];

/// A University of Illinois campus identity provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Campus {
    /// University of Illinois Springfield.
    Uis,
    /// University of Illinois Chicago.
    Uic,
    /// University of Illinois Urbana-Champaign.
    Uiuc,
}

impl Campus {
    /// The session and form value: `uis`, `uic`, or `uiuc`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uis => "uis",
            Self::Uic => "uic",
            Self::Uiuc => "uiuc",
        }
    }

    /// Parse a campus form or session value.
    pub fn parse(value: &str) -> Result<Self, OidcError> {
        match value {
            "uis" => Ok(Self::Uis),
            "uic" => Ok(Self::Uic),
            "uiuc" => Ok(Self::Uiuc),
            _ => Err(OidcError::InvalidCampus),
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            Self::Uis => "UIS",
            Self::Uic => "UIC",
            Self::Uiuc => "UIUC",
        }
    }

    fn auth_missing(self) -> &'static str {
        match self {
            Self::Uis => "Auth url not set in config",
            Self::Uic => "UIC auth url not set in config",
            Self::Uiuc => "UIUC auth url not set in config",
        }
    }

    fn token_missing(self) -> String {
        format!("{} token url not set in config", self.prefix())
    }

    fn user_missing(self) -> String {
        format!("{} User profile url not set in config", self.prefix())
    }

    fn introspect_url_missing(self) -> &'static str {
        match self {
            Self::Uis => "Introspect url not set in config",
            Self::Uic => "UIC Introspect url not set in config",
            Self::Uiuc => "UIUC Introspect url not set in config",
        }
    }

    fn introspect_credentials_missing(self) -> String {
        format!("{} Introspect Client ID or Secret not set!", self.prefix())
    }

    fn logout_missing(self) -> String {
        format!("{} logout url not set in config", self.prefix())
    }

    fn claims(self) -> Claims {
        match self {
            Self::Uis => Claims {
                uin: "uisedu_uin",
                preferred_first_name: Some("preferred_first_name"),
                groups: "uisedu_is_member_of",
            },
            Self::Uic => Claims {
                uin: "itrust_uin",
                preferred_first_name: None,
                groups: "is_member_of",
            },
            Self::Uiuc => Claims {
                uin: "itrust_uin",
                preferred_first_name: None,
                groups: "uiucedu_is_member_of",
            },
        }
    }
}

struct Claims {
    uin: &'static str,
    preferred_first_name: Option<&'static str>,
    groups: &'static str,
}

/// The account returned by a campus userinfo endpoint, plus the tokens from the code exchange.
#[derive(Debug, Clone)]
pub struct Profile {
    /// Campus that issued the profile.
    pub campus: Campus,
    /// University identification number. Accounts are upserted on this value.
    pub uin: String,
    /// NetID as the provider sent it. Lowercase it before storing, as the PHP callback does.
    pub netid: String,
    /// `given_name`.
    pub first_name: String,
    /// `family_name`.
    pub last_name: String,
    /// Present for UIS when the claim is set. UIC and UIUC do not map this claim.
    pub preferred_first_name: Option<String>,
    /// `given_name` and `family_name` joined and trimmed.
    pub name: String,
    /// Email as the provider sent it. Lowercase it before storing.
    pub email: String,
    /// Campus group names from the group claim. Empty when the claim is missing.
    pub groups: Vec<String>,
    /// Access token. Stored in plaintext, matching the PHP package.
    pub access_token: Option<String>,
    /// ID token.
    pub id_token: Option<String>,
    /// Refresh token.
    pub refresh_token: Option<String>,
    /// `expires_in` from the token response, in seconds.
    pub expires_in: Option<i64>,
    /// Scopes the token response granted.
    pub scopes: Vec<String>,
    /// Raw userinfo JSON.
    pub raw: Value,
}

/// Result of a token introspection call.
#[derive(Debug, Clone)]
pub struct Introspection {
    /// Whether the identity provider says the token is active.
    pub active: bool,
    /// Space-separated scopes from the introspection response.
    pub scope: String,
    /// Raw introspection JSON.
    pub raw: Value,
}

/// Refreshed tokens from a refresh-token grant.
#[derive(Debug, Clone)]
pub struct RefreshedToken {
    /// New access token.
    pub access_token: Option<String>,
    /// New refresh token, when the provider rotates it.
    pub refresh_token: Option<String>,
    /// Lifetime in seconds.
    pub expires_in: Option<i64>,
    /// Granted scopes.
    pub scopes: Vec<String>,
}

struct Endpoint {
    client_id: String,
    client_secret: String,
    auth_url: Option<String>,
    token_url: Option<String>,
    user_url: Option<String>,
    logout_url: Option<String>,
    config_url: Option<String>,
    introspect_url: Option<String>,
    introspect_client_id: Option<String>,
    introspect_client_secret: Option<String>,
    scopes: Vec<String>,
}

impl Endpoint {
    fn from_parts(
        client_id: Option<String>,
        client_secret: String,
        auth_url: Option<String>,
        token_url: Option<String>,
        user_url: Option<String>,
        logout_url: Option<String>,
        config_url: Option<String>,
        introspect_url: Option<String>,
        introspect_client_id: Option<String>,
        introspect_client_secret: Option<String>,
        scopes: Option<String>,
        default_scopes: &[&str],
    ) -> Self {
        Self {
            client_id: filled(client_id).unwrap_or_default(),
            client_secret,
            auth_url: filled(auth_url),
            token_url: filled(token_url),
            user_url: filled(user_url),
            logout_url: filled(logout_url),
            config_url: filled(config_url),
            introspect_url: filled(introspect_url),
            introspect_client_id: filled(introspect_client_id),
            introspect_client_secret: filled(introspect_client_secret),
            scopes: scope_list(scopes, default_scopes),
        }
    }

    fn load(campus: Campus) -> Self {
        let config = laravel::config();
        match campus {
            Campus::Uis => {
                let section = config.section::<UisOidc>().clone();
                Self::from_parts(
                    section.client_id,
                    section.client_secret,
                    section.auth_url,
                    section.token_url,
                    section.user_url,
                    section.logout_url,
                    section.config_url,
                    section.introspect_url,
                    section.introspect_client_id,
                    section.introspect_client_secret,
                    section.scopes,
                    UIS_SCOPES,
                )
            }
            Campus::Uic => {
                let section = config.section::<UicOidc>().clone();
                Self::from_parts(
                    section.client_id,
                    section.client_secret,
                    section.auth_url,
                    section.token_url,
                    section.user_url,
                    section.logout_url,
                    section.config_url,
                    section.introspect_url,
                    section.introspect_client_id,
                    section.introspect_client_secret,
                    section.scopes,
                    OTHER_SCOPES,
                )
            }
            Campus::Uiuc => {
                let section = config.section::<UiucOidc>().clone();
                Self::from_parts(
                    section.client_id,
                    section.client_secret,
                    section.auth_url,
                    section.token_url,
                    section.user_url,
                    section.logout_url,
                    section.config_url,
                    section.introspect_url,
                    section.introspect_client_id,
                    section.introspect_client_secret,
                    section.scopes,
                    OTHER_SCOPES,
                )
            }
        }
    }
}

/// One campus's OIDC client. Build it from [`Oidc::driver`] during a request.
#[derive(Debug, Clone)]
pub struct Driver {
    campus: Campus,
    client_id: String,
    client_secret: String,
    redirect_url: String,
    auth_url: Option<String>,
    token_url: Option<String>,
    user_url: Option<String>,
    logout_url: Option<String>,
    config_url: Option<String>,
    introspect_url: Option<String>,
    introspect_client_id: Option<String>,
    introspect_client_secret: Option<String>,
    scopes: Vec<String>,
}

impl Driver {
    pub(crate) fn load(campus: Campus) -> laravel::Result<Self> {
        let endpoint = Endpoint::load(campus);
        if endpoint.client_id.is_empty() {
            return Err(OidcError::MissingConfiguration {
                provider: campus.as_str(),
                keys: "client_id",
            }
            .into());
        }

        Ok(Self {
            campus,
            client_id: endpoint.client_id,
            client_secret: endpoint.client_secret,
            redirect_url: laravel::url::to("/auth/callback"),
            auth_url: endpoint.auth_url,
            token_url: endpoint.token_url,
            user_url: endpoint.user_url,
            logout_url: endpoint.logout_url,
            config_url: endpoint.config_url,
            introspect_url: endpoint.introspect_url,
            introspect_client_id: endpoint.introspect_client_id,
            introspect_client_secret: endpoint.introspect_client_secret,
            scopes: endpoint.scopes,
        })
    }

    /// Campus this driver talks to.
    pub fn campus(&self) -> Campus {
        self.campus
    }

    /// OpenID configuration URL, when set. Login fetches it for the issuer and JWKS.
    pub fn config_url(&self) -> Option<&str> {
        self.config_url.as_deref()
    }

    /// Store `state` and the PKCE verifier, then return the authorize URL.
    pub fn authorize(&self, session: &Session) -> laravel::Result<String> {
        let auth_url = self
            .auth_url
            .clone()
            .ok_or_else(|| OidcError::ValueNotFound(self.campus.auth_missing().to_owned()))?;
        let state = laravel::str::random(40);
        let nonce = laravel::str::random(40);
        let verifier = laravel::str::random(96);
        session.put("state", &state);
        session.put("nonce", &nonce);
        session.put("code_verifier", &verifier);

        let mut url = url::Url::parse(&auth_url).map_err(|_| {
            OidcError::ValueNotFound(format!(
                "{} is not a valid authorize URL",
                self.campus.prefix()
            ))
        })?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("client_id", &self.client_id);
            query.append_pair("redirect_uri", &self.redirect_url);
            query.append_pair("scope", &self.scopes.join(" "));
            query.append_pair("response_type", "code");
            query.append_pair("state", &state);
            query.append_pair("nonce", &nonce);
            query.append_pair("code_challenge", &code_challenge(&verifier));
            query.append_pair("code_challenge_method", "S256");
        }
        Ok(url.to_string())
    }

    /// Exchange the callback code for a profile. `state` and `code_verifier` are single-use.
    pub async fn user(
        &self,
        session: &Session,
        code: Option<&str>,
        state: Option<&str>,
        error: Option<&str>,
    ) -> laravel::Result<Profile> {
        let expected = session.pull::<String>("state").unwrap_or_default();
        let presented = state.unwrap_or("");
        if expected.is_empty() || !same_secret(&expected, presented) {
            return Err(OidcError::InvalidState.into());
        }
        if let Some(error) = error.filter(|error| !error.is_empty()) {
            return Err(OidcError::RequestFailed(error.to_owned()).into());
        }
        let Some(code) = code.filter(|code| !code.is_empty()) else {
            return Err(OidcError::CodeNotSet.into());
        };
        let verifier = session
            .pull::<String>("code_verifier")
            .filter(|verifier| !verifier.is_empty())
            .ok_or(OidcError::CodeVerifierNotSet)?;

        let token_url = self
            .token_url
            .clone()
            .ok_or_else(|| OidcError::ValueNotFound(self.campus.token_missing()))?;
        let token = post_json(
            &token_url,
            &TokenRequest {
                grant_type: "authorization_code",
                client_id: &self.client_id,
                client_secret: &self.client_secret,
                redirect_uri: Some(&self.redirect_url),
                code: Some(code),
                code_verifier: Some(&verifier),
                refresh_token: None,
            },
            Some((&self.client_id, &self.client_secret)),
        )
        .await?;
        let access_token = string_field(&token, "access_token").ok_or_else(|| {
            OidcError::RequestFailed("the token response has no access_token".to_owned())
        })?;
        let id_token = string_field(&token, "id_token")
            .ok_or_else(|| OidcError::InvalidIdToken("ID token is missing".to_owned()))?;
        let nonce = session
            .pull::<String>("nonce")
            .filter(|nonce| !nonce.is_empty())
            .ok_or(OidcError::NonceNotSet)?;
        let config_url = self.config_url.clone().ok_or_else(|| {
            OidcError::ValueNotFound(format!(
                "{} OpenID configuration URL is not set",
                self.campus.prefix()
            ))
        })?;
        crate::id_token::validate(&config_url, &self.client_id, &id_token, &nonce).await?;
        let user_url = self
            .user_url
            .clone()
            .ok_or_else(|| OidcError::ValueNotFound(self.campus.user_missing()))?;
        let userinfo = get_json(&user_url, &access_token).await?;
        let mut profile = map_profile(self.campus, &userinfo)?;
        profile.access_token = Some(access_token);
        profile.id_token = Some(id_token);
        profile.refresh_token = string_field(&token, "refresh_token");
        profile.expires_in = number_field(&token, "expires_in");
        profile.scopes = string_field(&token, "scope")
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        Ok(profile)
    }

    /// Exchange a refresh token. The callback does not call this.
    pub async fn refresh(&self, refresh_token: &str) -> laravel::Result<RefreshedToken> {
        let token_url = self
            .token_url
            .clone()
            .ok_or_else(|| OidcError::ValueNotFound(self.campus.token_missing()))?;
        let token = post_json(
            &token_url,
            &TokenRequest {
                grant_type: "refresh_token",
                client_id: &self.client_id,
                client_secret: &self.client_secret,
                redirect_uri: None,
                code: None,
                code_verifier: None,
                refresh_token: Some(refresh_token),
            },
            Some((&self.client_id, &self.client_secret)),
        )
        .await?;
        Ok(RefreshedToken {
            access_token: string_field(&token, "access_token"),
            refresh_token: string_field(&token, "refresh_token"),
            expires_in: number_field(&token, "expires_in"),
            scopes: string_field(&token, "scope")
                .unwrap_or_default()
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
        })
    }

    /// Ask the introspection endpoint whether `token` is active.
    ///
    /// The URL is `UIS_INTROSPECT_URL` (and the UIC and UIUC equivalents). The PHP providers read a
    /// top-level `introspect_url` key that the published config file never sets.
    pub async fn introspect(&self, token: &str) -> laravel::Result<Introspection> {
        let url = self.introspect_url.clone().ok_or_else(|| {
            OidcError::ValueNotFound(self.campus.introspect_url_missing().to_owned())
        })?;
        let (client_id, client_secret) = match (
            self.introspect_client_id.as_deref(),
            self.introspect_client_secret.as_deref(),
        ) {
            (Some(id), Some(secret)) if !id.is_empty() && !secret.is_empty() => (id, secret),
            _ => {
                return Err(
                    OidcError::ValueNotFound(self.campus.introspect_credentials_missing()).into(),
                );
            }
        };
        let body = post_json(
            &url,
            &IntrospectRequest {
                token,
                client_id,
                client_secret,
            },
            None,
        )
        .await?;
        Ok(Introspection {
            active: body.get("active").and_then(Value::as_bool).unwrap_or(false),
            scope: string_field(&body, "scope").unwrap_or_default(),
            raw: body,
        })
    }

    /// RP-initiated logout URL. `id_token` is sent as `id_token_hint`.
    pub fn logout_url(
        &self,
        id_token: &str,
        post_logout_redirect_uri: &str,
    ) -> laravel::Result<String> {
        if id_token.is_empty() {
            return Err(OidcError::InvalidIdToken("ID token is missing".to_owned()).into());
        }
        if post_logout_redirect_uri.is_empty() {
            return Err(OidcError::ValueNotFound(format!(
                "{} post logout redirect is not set",
                self.campus.prefix()
            ))
            .into());
        }
        let logout_url = self
            .logout_url
            .clone()
            .ok_or_else(|| OidcError::ValueNotFound(self.campus.logout_missing()))?;
        let mut url = url::Url::parse(&logout_url).map_err(|_| {
            OidcError::ValueNotFound(format!(
                "{} logout url is not a valid URL",
                self.campus.prefix()
            ))
        })?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("id_token_hint", id_token);
            query.append_pair("post_logout_redirect_uri", post_logout_redirect_uri);
        }
        Ok(url.to_string())
    }
}

/// Container entry point. Configuration is read when a method runs, not when the singleton is built.
#[derive(Clone, Debug, Default)]
pub struct Oidc;

impl Oidc {
    /// Whether `/login` shows the campus chooser.
    pub fn tri_campus(&self) -> bool {
        laravel::config()
            .section::<crate::config::OidcConfig>()
            .tri_campus_provider
    }

    /// Path or URL for the browser after login. Blank becomes `/`.
    pub fn redirect_to(&self) -> String {
        let target = laravel::config()
            .section::<crate::config::OidcConfig>()
            .redirect_to
            .clone();
        if target.trim().is_empty() {
            "/".to_owned()
        } else {
            target
        }
    }

    /// Driver for `uis`, `uic`, or `uiuc`.
    pub fn driver(&self, campus: &str) -> laravel::Result<Driver> {
        Driver::load(Campus::parse(campus)?)
    }
}

fn map_profile(campus: Campus, user: &Value) -> laravel::Result<Profile> {
    let claims = campus.claims();
    let first_name = required_claim(user, "given_name")?;
    let last_name = required_claim(user, "family_name")?;
    Ok(Profile {
        campus,
        uin: required_claim(user, claims.uin)?,
        netid: required_claim(user, "preferred_username")?,
        preferred_first_name: claims
            .preferred_first_name
            .and_then(|key| string_field(user, key)),
        name: format!("{first_name} {last_name}").trim().to_owned(),
        email: required_claim(user, "email")?,
        first_name,
        last_name,
        groups: group_list(user, claims.groups),
        access_token: None,
        id_token: None,
        refresh_token: None,
        expires_in: None,
        scopes: Vec::new(),
        raw: user.clone(),
    })
}

fn group_list(user: &Value, key: &str) -> Vec<String> {
    match user.get(key) {
        Some(Value::Array(items)) => items.iter().filter_map(group_name).collect(),
        Some(value) => group_name(value).into_iter().collect(),
        None => Vec::new(),
    }
}

fn group_name(value: &Value) -> Option<String> {
    match value {
        Value::String(group) if !group.trim().is_empty() => Some(group.trim().to_owned()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn required_claim(user: &Value, key: &str) -> laravel::Result<String> {
    string_field(user, key)
        .ok_or_else(|| OidcError::ValueNotFound(format!("Missing user claim [{key}]")).into())
}

fn string_field(value: &Value, key: &str) -> Option<String> {
    match value.get(key)? {
        Value::String(text) if !text.trim().is_empty() => Some(text.trim().to_owned()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn number_field(value: &Value, key: &str) -> Option<i64> {
    value.get(key).and_then(Value::as_i64).or_else(|| {
        value
            .get(key)
            .and_then(Value::as_u64)
            .and_then(|number| i64::try_from(number).ok())
    })
}

fn filled(value: Option<String>) -> Option<String> {
    value.and_then(|value| {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

fn scope_list(raw: Option<String>, defaults: &[&str]) -> Vec<String> {
    match filled(raw) {
        Some(raw) => {
            let scopes: Vec<String> = raw.split_whitespace().map(str::to_owned).collect();
            if scopes.is_empty() {
                defaults.iter().map(|scope| (*scope).to_owned()).collect()
            } else {
                scopes
            }
        }
        None => defaults.iter().map(|scope| (*scope).to_owned()).collect(),
    }
}

fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn same_secret(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in left.bytes().zip(right.bytes()) {
        diff |= left ^ right;
    }
    diff == 0
}

#[derive(Serialize)]
struct TokenRequest<'a> {
    grant_type: &'a str,
    client_id: &'a str,
    client_secret: &'a str,
    redirect_uri: Option<&'a str>,
    code: Option<&'a str>,
    code_verifier: Option<&'a str>,
    refresh_token: Option<&'a str>,
}

#[derive(Serialize)]
struct IntrospectRequest<'a> {
    token: &'a str,
    client_id: &'a str,
    client_secret: &'a str,
}

async fn post_json(
    url: &str,
    form: &impl Serialize,
    basic: Option<(&str, &str)>,
) -> laravel::Result<Value> {
    let mut pending = client::post(url).accept_json().form(form);
    if let Some((username, password)) = basic {
        pending = pending.basic_auth(username, password);
    }
    let response = pending
        .await
        .map_err(|error| OidcError::RequestFailed(error.to_string()))?;
    json_body(url, response)
}

async fn get_json(url: &str, token: &str) -> laravel::Result<Value> {
    let response = client::get(url)
        .accept_json()
        .token(token)
        .await
        .map_err(|error| OidcError::RequestFailed(error.to_string()))?;
    if !response.successful() {
        return Err(OidcError::RequestFailed(format!(
            "{url} returned {}: {}",
            response.status(),
            response.text()
        ))
        .into());
    }
    response
        .json()
        .map_err(|error| OidcError::RequestFailed(error.to_string()).into())
}

fn json_body(url: &str, response: ClientResponse) -> laravel::Result<Value> {
    // Introspection and token errors are often HTTP 200 with a JSON body. A non-JSON body is a failure.
    if !response.successful() {
        let text = response.text().to_owned();
        if let Ok(value) = serde_json::from_str::<Value>(&text) {
            return Ok(value);
        }
        return Err(OidcError::RequestFailed(format!(
            "{url} returned {}: {text}",
            response.status()
        ))
        .into());
    }
    response
        .json()
        .map_err(|error| OidcError::RequestFailed(error.to_string()).into())
}

#[cfg(test)]
mod tests {
    use super::code_challenge;

    #[test]
    fn pkce_challenge_is_s256() {
        assert_eq!(
            code_challenge("abc"),
            "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
        );
    }

    #[test]
    fn group_claims_keep_names_from_a_list_or_a_string() {
        let listed = serde_json::json!({ "groups": [" staff ", "", "faculty"] });
        assert_eq!(
            super::group_list(&listed, "groups"),
            vec!["staff".to_owned(), "faculty".to_owned()]
        );
        let single = serde_json::json!({ "groups": "admins" });
        assert_eq!(
            super::group_list(&single, "groups"),
            vec!["admins".to_owned()]
        );
        let missing = serde_json::json!({});
        assert!(super::group_list(&missing, "groups").is_empty());
    }
}
