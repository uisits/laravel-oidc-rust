use std::marker::PhantomData;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::accounts::OidcAccounts;
use crate::http::{callback, login, logout, show_discovery, update_discovery};
use crate::oidc::Oidc;

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers OIDC configuration, routes, the campus page, assets, the user-column migration, and
/// `oidc:install`.
///
/// `U` is the application's user. Register it with
/// `providers.add(OidcServiceProvider::<User>::new())`, implement [`OidcAccounts`](crate::OidcAccounts)
/// for `User`, and call `auth.discover("laravel_oidc_rust")` next to the session guard so guests
/// are sent to `/login`.
pub struct OidcServiceProvider<U> {
    _user: PhantomData<fn() -> U>,
}

impl<U> OidcServiceProvider<U> {
    /// Provider for the application's user type.
    pub const fn new() -> Self {
        Self { _user: PhantomData }
    }
}

impl<U> Default for OidcServiceProvider<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> ServiceProvider for OidcServiceProvider<U>
where
    U: OidcAccounts,
{
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(async |_| Ok(Oidc));
        app.discover(env!("CARGO_CRATE_NAME"));
        app.views()
            .namespace("laravel-oidc", laravel::embed!("resources/views"));
        app.routing()
            .assets("laravel-oidc", laravel::embed!("public"));
        app.migrations().add(migrations());
        app.routing().web(|route| {
            route.get("/login", login);
            route.get("/auth/callback", callback::<U>);
            route.get("/logout", logout::<U>);
            route.get("/tri-campus-discovery", show_discovery);
            route.post("/tri-campus-discovery", update_discovery);
        });
    }

    async fn boot(&self, _app: &Container) -> laravel::Result<()> {
        Ok(())
    }
}
