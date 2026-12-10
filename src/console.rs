use laravel::console::{Console, command};

/// Print the environment variables this package reads and remind you to migrate.
#[command("oidc:install")]
pub async fn install(console: &mut Console) {
    console
        .line("Shibboleth OIDC reads its settings from the environment. No files are published.");
    console.line("Add the user columns with `laravel migrate`, then set the variables you need:");
    console.line("");
    console.line("TRI_CAMPUS_PROVIDER=true");
    console.line("OIDC_REDIRECT_TO=/");
    for campus in ["UIS", "UIC", "UIUC"] {
        console.line("");
        console.line(&format!("# {campus}"));
        for name in [
            "OIDC_CONFIG_URL",
            "OIDC_CLIENT_ID",
            "OIDC_SECRET_ID",
            "OIDC_AUTH_URL",
            "OIDC_TOKEN_URL",
            "OIDC_USER_URL",
            "OIDC_LOGOUT_URL",
            "OIDC_SCOPES",
            "INTROSPECT_URL",
            "INTROSPECT_CLIENT_ID",
            "INTROSPECT_CLIENT_SECRET",
        ] {
            console.line(&format!("{campus}_{name}="));
        }
    }
    console.line("");
    console.line("Login checks the ID token against the issuer and JWKS at OIDC_CONFIG_URL.");
    console.line(
        "Register OidcServiceProvider and auth.discover(\"laravel_oidc_rust\") in src/app.rs.",
    );
    console.line("This package does not install a roles library. Authorize with policies.");
}
