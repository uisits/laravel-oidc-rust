use laravel::auth::Auth;
use laravel::container::Inject;
use laravel::http::{Next, Request, Response, StatusCode, middleware};
use laravel::prelude::*;
use laravel::validation::ValidRequest;

use crate::accounts::OidcAccounts;
use crate::errors::OidcError;
use crate::oidc::{Campus, Introspection, Oidc};

/// Scopes a token must include. An empty list does not check scopes.
#[derive(Clone, Debug, Default)]
pub struct RequiredScopes(Vec<String>);

impl RequiredScopes {
    /// Scopes required by a route, such as `RequiredScopes::new(["openid", "profile"])`.
    pub fn new(scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self(scopes.into_iter().map(Into::into).collect())
    }
}

/// `GET /login`. Shows the campus chooser, or sends the browser to UIS when tri-campus mode is off.
#[laravel::auth::page(login)]
pub async fn login(
    session: Session,
    oidc: Inject<Oidc>,
    request: Request,
) -> laravel::Result<Response> {
    if oidc.tri_campus() {
        return Ok(campus_page()?.into_response());
    }
    session.put("oidc.campus", Campus::Uis.as_str());
    let url = oidc.driver(Campus::Uis.as_str())?.authorize(&session)?;
    Ok(redirect_away(&request, url))
}

/// `GET /auth/callback`. Exchanges the code and logs in the account `U::upsert_oidc` returns.
pub async fn callback<U: OidcAccounts>(
    auth: Auth<U>,
    session: Session,
    oidc: Inject<Oidc>,
    Query(query): Query<CallbackQuery>,
    request: Request,
) -> laravel::Result<Response> {
    let driver = driver_for_session(&session, &oidc)?;
    let profile = driver
        .user(
            &session,
            query.code.as_deref(),
            query.state.as_deref(),
            query.error.as_deref(),
        )
        .await?;
    let id_token = profile
        .id_token
        .clone()
        .ok_or_else(|| OidcError::InvalidIdToken("ID token is missing".to_owned()))?;
    session.put("oidc.id_token", &id_token);
    let user = U::upsert_oidc(&profile).await?;
    auth.login(&user).await?;
    Ok(redirect_away(&request, oidc.redirect_to()))
}

/// `GET /logout`. Clears the local session, then redirects to the campus logout URL.
pub async fn logout<U: OidcAccounts>(
    auth: Auth<U>,
    session: Session,
    oidc: Inject<Oidc>,
    request: Request,
) -> laravel::Result<Response> {
    let driver = driver_for_session(&session, &oidc)?;
    if !auth.check().await? {
        return Err(OidcError::Unauthenticated.into());
    }
    let id_token = session
        .get::<String>("oidc.id_token")
        .filter(|token| !token.is_empty())
        .ok_or_else(|| OidcError::InvalidIdToken("ID token is missing".to_owned()))?;
    let url = driver.logout_url(&id_token, &post_logout_redirect(&oidc))?;
    auth.logout().await.map_err(|_| OidcError::InvalidLogout)?;
    Ok(redirect_away(&request, url))
}

/// `GET /tri-campus-discovery`. Same chooser as `/login` when tri-campus mode is on.
pub async fn show_discovery(oidc: Inject<Oidc>) -> laravel::Result<Response> {
    if !oidc.tri_campus() {
        return Err(laravel::abort(404));
    }
    Ok(campus_page()?.into_response())
}

/// `POST /tri-campus-discovery`. Stores the chosen campus and redirects to that provider.
pub async fn update_discovery(
    session: Session,
    oidc: Inject<Oidc>,
    input: ValidRequest<CampusChoice>,
) -> laravel::Result<Response> {
    if !oidc.tri_campus() {
        return Err(laravel::abort(404));
    }
    let campus = input.campus.clone();
    session.put("oidc.campus", &campus);
    let url = oidc.driver(&campus)?.authorize(&session)?;
    Ok(redirect_away(input.request(), url))
}

/// Rejects a request whose bearer token is missing, inactive, or missing `scopes`.
///
/// Attach it on a `web` route so the session can supply `oidc.campus`. A missing `Authorization`
/// header is `403`. An empty bearer, an inactive token, or a missing scope is `401` JSON. A
/// missing campus is `500`.
#[middleware]
pub async fn introspect(
    oidc: Inject<Oidc>,
    session: Session,
    request: Request,
    next: Next,
    scopes: RequiredScopes,
) -> laravel::Result<Response> {
    if request.header("authorization").is_none() {
        return Ok(message(
            StatusCode::FORBIDDEN,
            "Authorization Header not found!",
        ));
    }
    let Some(token) = request.bearer_token() else {
        return Ok(message(StatusCode::UNAUTHORIZED, "Token not set!"));
    };
    let campus = session
        .get::<String>("oidc.campus")
        .ok_or(OidcError::CampusNotSet)?;
    Campus::parse(&campus).map_err(|_| OidcError::UnknownCampus)?;
    let report = oidc.driver(&campus)?.introspect(token).await?;
    if !report.active {
        return Ok(message(StatusCode::UNAUTHORIZED, "Invalid Token!"));
    }
    if let Some(missing) = missing_scopes(&report, &scopes.0) {
        return Ok(message(
            StatusCode::UNAUTHORIZED,
            &format!("Missing scopes {missing}"),
        ));
    }
    Ok(next.run(request).await)
}

fn post_logout_redirect(oidc: &Oidc) -> String {
    let target = oidc.redirect_to();
    if target.starts_with("http://") || target.starts_with("https://") {
        target
    } else {
        laravel::url::to(&target)
    }
}

fn driver_for_session(session: &Session, oidc: &Oidc) -> laravel::Result<crate::oidc::Driver> {
    let campus = session
        .get::<String>("oidc.campus")
        .ok_or(OidcError::CampusNotSet)?;
    Campus::parse(&campus).map_err(|_| OidcError::UnknownCampus)?;
    oidc.driver(&campus)
}

fn missing_scopes(report: &Introspection, required: &[String]) -> Option<String> {
    if required.is_empty() {
        return None;
    }
    let granted: Vec<&str> = report.scope.split_whitespace().collect();
    let missing: Vec<&str> = required
        .iter()
        .map(String::as_str)
        .filter(|scope| !granted.contains(scope))
        .collect();
    (!missing.is_empty()).then(|| missing.join(","))
}

fn message(status: StatusCode, text: &str) -> Response {
    (status, Json(serde_json::json!({ "message": text }))).into_response()
}

fn campus_page() -> laravel::Result<impl IntoResponse> {
    let app_name = laravel::config().app.name.clone();
    Ok(view("laravel-oidc::tri-campus", data! { app_name }))
}

/// Inertia follows same-origin redirects. A cross-origin hop answers `409` with `X-Inertia-Location`.
fn redirect_away(request: &Request, target: String) -> Response {
    if request.header("x-inertia").is_some() && target.contains("://") {
        return Redirect::to(target.clone())
            .status(409)
            .with_header("x-inertia-location", target)
            .into_response();
    }
    Redirect::to(target).into_response()
}

#[laravel::query]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

#[laravel::input]
#[validate(anyone)]
pub struct CampusChoice {
    #[validate(required, one_of("uis", "uic", "uiuc"))]
    campus: String,
}
