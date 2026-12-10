//! Shibboleth OIDC login for the University of Illinois campuses.
//!
//! The HTTP contract matches `uisits/laravel-oidc`: `/login`, `/auth/callback`, `/logout`, and
//! `/tri-campus-discovery`, with session keys `state`, `nonce`, `code_verifier`, `oidc.campus`,
//! and `oidc.id_token`.

mod accounts;
mod config;
mod console;
mod errors;
mod http;
mod id_token;
mod oidc;
mod provider;

pub use accounts::OidcAccounts;
pub use config::{OidcConfig, UicOidc, UisOidc, UiucOidc};
pub use errors::OidcError;
pub use http::{
    RequiredScopes, callback, introspect, login, logout, show_discovery, update_discovery,
};
pub use oidc::{Campus, Driver, Introspection, Oidc, Profile, RefreshedToken};
pub use provider::OidcServiceProvider;
