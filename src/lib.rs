use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use url::Url;

#[derive(Debug, Clone)]
pub struct Config {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
}

impl Config {
    pub fn new(issuer: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            client_secret: String::new(),
            redirect_uri: String::new(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkcePair {
    pub code_verifier: String,
    pub code_challenge: String,
    pub method: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    InvalidConfig(&'static str),
    OAuth { code: String, description: String },
    StateMismatch,
    IssuerMismatch,
    MissingCode,
    RandomFailure,
    UrlParse(String),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid config: {msg}"),
            Self::OAuth { code, description } if description.is_empty() => {
                write!(f, "TrustPort OAuth error: {code}")
            }
            Self::OAuth { code, description } => {
                write!(f, "TrustPort OAuth error ({code}): {description}")
            }
            Self::StateMismatch => write!(f, "OAuth state mismatch"),
            Self::IssuerMismatch => write!(f, "OAuth issuer mismatch"),
            Self::MissingCode => write!(f, "missing authorization code in callback"),
            Self::RandomFailure => write!(f, "CSPRNG failure"),
            Self::UrlParse(msg) => write!(f, "URL parse error: {msg}"),
        }
    }
}

impl std::error::Error for IdentityError {}

fn random_b64_token(len: usize) -> Result<String, IdentityError> {
    let mut buf = vec![0u8; len];
    getrandom::getrandom(&mut buf).map_err(|_| IdentityError::RandomFailure)?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

pub fn generate_pkce() -> Result<PkcePair, IdentityError> {
    let verifier = random_b64_token(48)?;
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest);
    Ok(PkcePair {
        code_verifier: verifier,
        code_challenge: challenge,
        method: "S256",
    })
}

pub fn generate_state() -> Result<String, IdentityError> {
    random_b64_token(32)
}

pub fn generate_nonce() -> Result<String, IdentityError> {
    random_b64_token(32)
}

pub struct Client {
    issuer: String,
    config: Config,
}

impl Client {
    pub fn new(mut config: Config) -> Result<Self, IdentityError> {
        let issuer = config.issuer.trim().trim_end_matches('/').to_string();
        if issuer.is_empty() {
            return Err(IdentityError::InvalidConfig("issuer is required"));
        }
        if config.scopes.is_empty() {
            config.scopes = vec!["openid".into(), "profile".into(), "email".into()];
        }
        Ok(Self { issuer, config })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn build_authorization_url(
        &self,
        state: Option<&str>,
        nonce: Option<&str>,
        code_challenge: Option<&str>,
        override_redirect_uri: Option<&str>,
    ) -> Result<String, IdentityError> {
        if self.config.client_id.trim().is_empty() {
            return Err(IdentityError::InvalidConfig("client_id is required"));
        }
        let redirect = override_redirect_uri
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.config.redirect_uri);
        if redirect.trim().is_empty() {
            return Err(IdentityError::InvalidConfig("redirect_uri is required"));
        }

        let mut url = Url::parse(&format!("{}/oauth/authorize", self.issuer))
            .map_err(|e| IdentityError::UrlParse(e.to_string()))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("response_type", "code");
            pairs.append_pair("client_id", &self.config.client_id);
            pairs.append_pair("redirect_uri", redirect);
            pairs.append_pair("scope", &self.config.scopes.join(" "));
            if let Some(s) = state.filter(|s| !s.is_empty()) {
                pairs.append_pair("state", s);
            }
            if let Some(n) = nonce.filter(|s| !s.is_empty()) {
                pairs.append_pair("nonce", n);
            }
            if let Some(cc) = code_challenge.filter(|s| !s.is_empty()) {
                pairs.append_pair("code_challenge", cc);
                pairs.append_pair("code_challenge_method", "S256");
            }
        }
        Ok(url.into())
    }

    pub fn verify_callback(
        &self,
        params: &HashMap<String, String>,
        expected_state: Option<&str>,
    ) -> Result<String, IdentityError> {
        if let Some(err) = params.get("error").filter(|s| !s.is_empty()) {
            return Err(IdentityError::OAuth {
                code: err.clone(),
                description: params.get("error_description").cloned().unwrap_or_default(),
            });
        }
        if let Some(expected) = expected_state.filter(|s| !s.is_empty()) {
            let actual = params.get("state").map(String::as_str).unwrap_or("");
            if !constant_time_eq(expected.as_bytes(), actual.as_bytes()) {
                return Err(IdentityError::StateMismatch);
            }
        }
        if let Some(iss) = params.get("iss").filter(|s| !s.is_empty()) {
            if iss.trim_end_matches('/') != self.issuer {
                return Err(IdentityError::IssuerMismatch);
            }
        }
        params
            .get("code")
            .filter(|s| !s.is_empty())
            .cloned()
            .ok_or(IdentityError::MissingCode)
    }

    pub fn build_logout_url(
        &self,
        post_logout_redirect_uri: Option<&str>,
        state: Option<&str>,
    ) -> Result<String, IdentityError> {
        let mut url = Url::parse(&format!("{}/oidc/logout", self.issuer))
            .map_err(|e| IdentityError::UrlParse(e.to_string()))?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(r) = post_logout_redirect_uri.filter(|s| !s.is_empty()) {
                pairs.append_pair("post_logout_redirect_uri", r);
            }
            if let Some(s) = state.filter(|s| !s.is_empty()) {
                pairs.append_pair("state", s);
            }
        }
        let s: String = url.into();
        Ok(s.trim_end_matches('?').to_string())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
