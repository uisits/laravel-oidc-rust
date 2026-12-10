use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use laravel::http::client;
use serde::Deserialize;
use serde_json::Value;

use crate::errors::OidcError;

/// Check `id_token` against the campus OpenID provider.
///
/// `config_url` is the discovery document. Keys come from its `jwks_uri`, or from a `keys` array
/// on that document when it has no `jwks_uri`. The header `jku` is ignored so the token cannot
/// choose its own keys. HMAC algorithms are rejected so the client secret is never the signing key.
pub(crate) async fn validate(
    config_url: &str,
    client_id: &str,
    id_token: &str,
    nonce: &str,
) -> laravel::Result<()> {
    let document = fetch_json(config_url).await?;
    let issuer = string_field(&document, "issuer")
        .ok_or_else(|| OidcError::ValueNotFound("OpenID configuration has no issuer".to_owned()))?;
    let jwks = match string_field(&document, "jwks_uri") {
        Some(jwks_uri) => {
            let url = url::Url::parse(config_url)
                .and_then(|base| base.join(&jwks_uri))
                .map_err(|_| {
                    OidcError::ValueNotFound(
                        "OpenID configuration jwks_uri is not a URL".to_owned(),
                    )
                })?;
            fetch_json(url.as_str()).await?
        }
        None if document.get("keys").is_some() => document,
        None => {
            return Err(OidcError::ValueNotFound(
                "OpenID configuration has no jwks_uri".to_owned(),
            )
            .into());
        }
    };
    verify(id_token, &jwks, &issuer, client_id, nonce)?;
    Ok(())
}

fn verify(
    id_token: &str,
    jwks: &Value,
    issuer: &str,
    client_id: &str,
    nonce: &str,
) -> Result<(), OidcError> {
    let header = decode_header(id_token).map_err(|_| invalid("ID token is malformed"))?;
    let algorithm = match header.alg {
        Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 => header.alg,
        _ => return Err(invalid("ID token signature is invalid")),
    };
    let key = rsa_key(jwks, header.kid.as_deref())?;
    if let Some(announced) = key.alg
        && announced != algorithm
    {
        return Err(invalid("ID token signature is invalid"));
    }
    let decoding = DecodingKey::from_rsa_components(key.n, key.e)
        .map_err(|_| invalid("ID token signature is invalid"))?;
    let mut validation = Validation::new(algorithm);
    // jsonwebtoken skips iss and aud when the claim is absent unless they are required.
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[client_id]);
    let data = decode::<IdClaims>(id_token, &decoding, &validation).map_err(reject)?;
    let token_nonce = data.claims.nonce.as_deref().unwrap_or("");
    if !same_secret(token_nonce, nonce) {
        return Err(invalid("ID token nonce does not match"));
    }
    Ok(())
}

struct RsaParts<'a> {
    n: &'a str,
    e: &'a str,
    alg: Option<Algorithm>,
}

fn rsa_key<'a>(jwks: &'a Value, kid: Option<&str>) -> Result<RsaParts<'a>, OidcError> {
    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("ID token key was not found"))?;
    let mut found = None;
    for key in keys {
        if key.get("kty").and_then(Value::as_str) != Some("RSA") {
            continue;
        }
        if let Some(use_) = key.get("use").and_then(Value::as_str)
            && use_ != "sig"
        {
            continue;
        }
        if let Some(kid) = kid
            && key.get("kid").and_then(Value::as_str) != Some(kid)
        {
            continue;
        }
        if found.is_some() && kid.is_none() {
            return Err(invalid("ID token key was not found"));
        }
        found = Some(key);
        if kid.is_some() {
            break;
        }
    }
    let Some(key) = found else {
        return Err(invalid("ID token key was not found"));
    };
    let n = key
        .get("n")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("ID token key was not found"))?;
    let e = key
        .get("e")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("ID token key was not found"))?;
    let alg = key
        .get("alg")
        .and_then(Value::as_str)
        .map(|name| match name {
            "RS256" => Some(Algorithm::RS256),
            "RS384" => Some(Algorithm::RS384),
            "RS512" => Some(Algorithm::RS512),
            _ => None,
        })
        .unwrap_or(None);
    if key.get("alg").and_then(Value::as_str).is_some() && alg.is_none() {
        return Err(invalid("ID token signature is invalid"));
    }
    Ok(RsaParts { n, e, alg })
}

fn reject(error: jsonwebtoken::errors::Error) -> OidcError {
    let reason = match error.kind() {
        ErrorKind::ExpiredSignature => "ID token is expired",
        ErrorKind::InvalidAudience => "ID token audience does not match the client",
        ErrorKind::InvalidIssuer => "ID token issuer does not match the identity provider",
        ErrorKind::InvalidSignature | ErrorKind::InvalidAlgorithm => {
            "ID token signature is invalid"
        }
        ErrorKind::MissingRequiredClaim(claim) => match claim.as_str() {
            "aud" => "ID token audience does not match the client",
            "iss" => "ID token issuer does not match the identity provider",
            "exp" => "ID token is expired",
            _ => "ID token is invalid",
        },
        _ => "ID token is invalid",
    };
    invalid(reason)
}

fn invalid(reason: &str) -> OidcError {
    OidcError::InvalidIdToken(reason.to_owned())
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

fn string_field(value: &Value, key: &str) -> Option<String> {
    match value.get(key)? {
        Value::String(text) if !text.trim().is_empty() => Some(text.trim().to_owned()),
        _ => None,
    }
}

#[derive(Deserialize)]
struct IdClaims {
    nonce: Option<String>,
}

async fn fetch_json(url: &str) -> laravel::Result<Value> {
    let response = client::get(url)
        .accept_json()
        .await
        .map_err(|error| OidcError::RequestFailed(error.to_string()))?;
    if !response.successful() {
        return Err(
            OidcError::RequestFailed(format!("{url} returned {}", response.status())).into(),
        );
    }
    response
        .json()
        .map_err(|error| OidcError::RequestFailed(error.to_string()).into())
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, get_current_timestamp};
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use rsa::traits::PublicKeyParts;
    use serde::Serialize;
    use serde_json::{Value, json};

    use super::verify;

    struct Key {
        encoding: EncodingKey,
        jwks: Value,
    }

    fn key() -> &'static Key {
        static KEY: OnceLock<Key> = OnceLock::new();
        KEY.get_or_init(|| {
            let mut rng = rand::thread_rng();
            let private = RsaPrivateKey::new(&mut rng, 2048).expect("rsa key");
            let pem = private
                .to_pkcs8_pem(LineEnding::LF)
                .expect("pem")
                .to_string();
            let jwks = json!({
                "keys": [{
                    "kty": "RSA",
                    "kid": "test-key",
                    "use": "sig",
                    "alg": "RS256",
                    "n": URL_SAFE_NO_PAD.encode(private.n().to_bytes_be()),
                    "e": URL_SAFE_NO_PAD.encode(private.e().to_bytes_be()),
                }]
            });
            Key {
                encoding: EncodingKey::from_rsa_pem(pem.as_bytes()).expect("encoding key"),
                jwks,
            }
        })
    }

    #[derive(Serialize)]
    struct Claims<'a> {
        iss: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        aud: Option<Value>,
        exp: u64,
        nonce: &'a str,
    }

    fn token(claims: &Claims<'_>) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key".into());
        encode(&header, claims, &key().encoding).expect("sign")
    }

    fn claims<'a>(nonce: &'a str) -> Claims<'a> {
        Claims {
            iss: "https://uis.test",
            aud: Some(json!("test-client")),
            exp: get_current_timestamp() + 3600,
            nonce,
        }
    }

    #[test]
    fn a_signed_token_matches_issuer_audience_expiry_and_nonce() {
        let claims = claims("nonce-value");
        verify(
            &token(&claims),
            &key().jwks,
            "https://uis.test",
            "test-client",
            "nonce-value",
        )
        .unwrap();
    }

    #[test]
    fn an_audience_list_that_includes_the_client_is_accepted() {
        let mut claims = claims("nonce-value");
        claims.aud = Some(json!(["other", "test-client"]));
        verify(
            &token(&claims),
            &key().jwks,
            "https://uis.test",
            "test-client",
            "nonce-value",
        )
        .unwrap();
    }

    #[test]
    fn the_wrong_nonce_is_rejected() {
        let claims = claims("nonce-value");
        let error = verify(
            &token(&claims),
            &key().jwks,
            "https://uis.test",
            "test-client",
            "other-nonce",
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "ID token nonce does not match");
    }

    #[test]
    fn the_wrong_issuer_audience_or_expiry_is_rejected() {
        let mut expired = claims("nonce-value");
        expired.exp = get_current_timestamp().saturating_sub(120);
        let expired = verify(
            &token(&expired),
            &key().jwks,
            "https://uis.test",
            "test-client",
            "nonce-value",
        )
        .unwrap_err();
        assert_eq!(expired.to_string(), "ID token is expired");

        let claims = claims("nonce-value");
        let issuer = verify(
            &token(&claims),
            &key().jwks,
            "https://other.test",
            "test-client",
            "nonce-value",
        )
        .unwrap_err();
        assert_eq!(
            issuer.to_string(),
            "ID token issuer does not match the identity provider"
        );

        let audience = verify(
            &token(&claims),
            &key().jwks,
            "https://uis.test",
            "other-client",
            "nonce-value",
        )
        .unwrap_err();
        assert_eq!(
            audience.to_string(),
            "ID token audience does not match the client"
        );
    }

    #[test]
    fn a_token_signed_by_another_key_is_rejected() {
        let mut rng = rand::thread_rng();
        let other = RsaPrivateKey::new(&mut rng, 2048).expect("rsa key");
        let pem = other.to_pkcs8_pem(LineEnding::LF).expect("pem").to_string();
        let encoding = EncodingKey::from_rsa_pem(pem.as_bytes()).expect("encoding key");
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key".into());
        let forged = encode(&header, &claims("nonce-value"), &encoding).expect("sign");
        let error = verify(
            &forged,
            &key().jwks,
            "https://uis.test",
            "test-client",
            "nonce-value",
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "ID token signature is invalid");
    }
}
