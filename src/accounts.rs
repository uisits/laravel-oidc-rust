use std::future::Future;

use laravel::auth::Authenticatable;

use crate::oidc::Profile;

/// Persists an OIDC profile as the application's user and returns that user for `Auth::login`.
///
/// The package cannot name the application's `User` type. Implement this on that model and
/// register `OidcServiceProvider::<User>`. Look the account up by [`Profile::uin`]; a second login
/// for the same UIN updates the row instead of inserting another.
pub trait OidcAccounts: Authenticatable + Clone + Send + Sync + 'static {
    /// Insert or update the account for this profile.
    fn upsert_oidc(profile: &Profile) -> impl Future<Output = laravel::Result<Self>> + Send;
}
