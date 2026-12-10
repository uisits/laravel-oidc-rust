use laravel::config::Section;

/// Package-wide OIDC settings.
///
/// `TRI_CAMPUS_PROVIDER` defaults to true, matching the published PHP config: `/login` shows the
/// campus chooser until an application turns it off.
#[derive(Debug, Clone, Section)]
pub struct OidcConfig {
    #[env("TRI_CAMPUS_PROVIDER", default = true)]
    pub tri_campus_provider: bool,
    /// Where to send the browser after a successful callback. Empty means `/`.
    #[env("OIDC_REDIRECT_TO", default = "/")]
    pub redirect_to: String,
}

/// University of Illinois Springfield. Environment names match `uisits/laravel-oidc`.
#[derive(Debug, Clone, Section)]
pub struct UisOidc {
    #[env("UIS_OIDC_CONFIG_URL")]
    pub config_url: Option<String>,
    #[env("UIS_OIDC_CLIENT_ID")]
    pub client_id: Option<String>,
    #[env("UIS_OIDC_SECRET_ID", default = "")]
    pub client_secret: String,
    #[env("UIS_OIDC_AUTH_URL")]
    pub auth_url: Option<String>,
    #[env("UIS_OIDC_TOKEN_URL")]
    pub token_url: Option<String>,
    #[env("UIS_OIDC_USER_URL")]
    pub user_url: Option<String>,
    #[env("UIS_OIDC_LOGOUT_URL")]
    pub logout_url: Option<String>,
    #[env("UIS_INTROSPECT_URL")]
    pub introspect_url: Option<String>,
    #[env("UIS_INTROSPECT_CLIENT_ID")]
    pub introspect_client_id: Option<String>,
    #[env("UIS_INTROSPECT_CLIENT_SECRET")]
    pub introspect_client_secret: Option<String>,
    #[env("UIS_OIDC_SCOPES")]
    pub scopes: Option<String>,
}

/// University of Illinois Chicago.
#[derive(Debug, Clone, Section)]
pub struct UicOidc {
    #[env("UIC_OIDC_CONFIG_URL")]
    pub config_url: Option<String>,
    #[env("UIC_OIDC_CLIENT_ID")]
    pub client_id: Option<String>,
    #[env("UIC_OIDC_SECRET_ID", default = "")]
    pub client_secret: String,
    #[env("UIC_OIDC_AUTH_URL")]
    pub auth_url: Option<String>,
    #[env("UIC_OIDC_TOKEN_URL")]
    pub token_url: Option<String>,
    #[env("UIC_OIDC_USER_URL")]
    pub user_url: Option<String>,
    #[env("UIC_OIDC_LOGOUT_URL")]
    pub logout_url: Option<String>,
    #[env("UIC_INTROSPECT_URL")]
    pub introspect_url: Option<String>,
    #[env("UIC_INTROSPECT_CLIENT_ID")]
    pub introspect_client_id: Option<String>,
    #[env("UIC_INTROSPECT_CLIENT_SECRET")]
    pub introspect_client_secret: Option<String>,
    #[env("UIC_OIDC_SCOPES")]
    pub scopes: Option<String>,
}

/// University of Illinois Urbana-Champaign.
#[derive(Debug, Clone, Section)]
pub struct UiucOidc {
    #[env("UIUC_OIDC_CONFIG_URL")]
    pub config_url: Option<String>,
    #[env("UIUC_OIDC_CLIENT_ID")]
    pub client_id: Option<String>,
    #[env("UIUC_OIDC_SECRET_ID", default = "")]
    pub client_secret: String,
    #[env("UIUC_OIDC_AUTH_URL")]
    pub auth_url: Option<String>,
    #[env("UIUC_OIDC_TOKEN_URL")]
    pub token_url: Option<String>,
    #[env("UIUC_OIDC_USER_URL")]
    pub user_url: Option<String>,
    #[env("UIUC_OIDC_LOGOUT_URL")]
    pub logout_url: Option<String>,
    #[env("UIUC_INTROSPECT_URL")]
    pub introspect_url: Option<String>,
    #[env("UIUC_INTROSPECT_CLIENT_ID")]
    pub introspect_client_id: Option<String>,
    #[env("UIUC_INTROSPECT_CLIENT_SECRET")]
    pub introspect_client_secret: Option<String>,
    #[env("UIUC_OIDC_SCOPES")]
    pub scopes: Option<String>,
}
