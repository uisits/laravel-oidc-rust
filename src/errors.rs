use thiserror::Error;

use laravel::errors::Status;

/// Failures from the OIDC login, callback, logout, and token introspection flows.
#[derive(Debug, Error, Status)]
pub enum OidcError {
    /// The session has no `oidc.campus` value.
    #[error("Campus not set")]
    #[status(500)]
    CampusNotSet,

    /// The session campus is not `uis`, `uic`, or `uiuc`.
    #[error("Campus not set!")]
    #[status(500)]
    UnknownCampus,

    /// A campus endpoint or claim the flow needs is empty.
    #[error("{0}")]
    #[status(500)]
    ValueNotFound(String),

    /// `client_id` is missing. The secret may be empty; the redirect URL is always computed.
    #[error("Missing required configuration keys [{keys}] for [{provider}] OAuth provider.")]
    #[status(500)]
    MissingConfiguration {
        provider: &'static str,
        keys: &'static str,
    },

    /// The callback `state` does not match the value stored at redirect time.
    #[error("Invalid state")]
    #[status(403)]
    InvalidState,

    /// The callback has no authorization code.
    #[error("Authorization code not set")]
    #[status(400)]
    CodeNotSet,

    /// The session has no PKCE `code_verifier`.
    #[error("Code verifier not set")]
    #[status(400)]
    CodeVerifierNotSet,

    /// The session has no OIDC `nonce`.
    #[error("Nonce not set")]
    #[status(400)]
    NonceNotSet,

    /// The ID token is missing or failed issuer, audience, expiry, nonce, or signature checks.
    #[error("{0}")]
    #[status(401)]
    InvalidIdToken(String),

    /// Logout was requested without a logged-in user.
    #[error("Unauthenticated.")]
    #[status(401)]
    Unauthenticated,

    /// The local session could not be cleared during logout.
    #[error("User logout failed!")]
    #[status(500)]
    InvalidLogout,

    /// `driver` was asked for a campus other than `uis`, `uic`, or `uiuc`.
    #[error("Invalid Campus Selection")]
    #[status(422)]
    InvalidCampus,

    /// The identity provider request failed or returned a body this crate could not use.
    #[error("{0}")]
    #[status(502)]
    RequestFailed(String),
}
