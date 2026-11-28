# TrustPort Identity Rust SDK

Official Rust SDK for integrating **TrustPort Identity** into Axum, Actix Web, Rocket, and Rust services using OAuth 2.0, OpenID Connect (OIDC), and PKCE.

## Installation

```toml
[dependencies]
trustportidentity-identity = { git = "https://github.com/trustportidentity/identity-rust.git", tag = "v1.0.0" }
```

## Quick Start

```rust
use trustportidentity_identity::{Client, Config, generate_nonce, generate_pkce, generate_state};

let mut cfg = Config::new("https://id.trustportidentity.com", "YOUR_CLIENT_ID");
cfg.redirect_uri = "https://app.example.com/auth/callback".into();
let client = Client::new(cfg)?;

let pkce = generate_pkce()?;
let state = generate_state()?;
let nonce = generate_nonce()?;

let auth_url = client.build_authorization_url(
    Some(&state),
    Some(&nonce),
    Some(&pkce.code_challenge),
    None,
)?;
```

## Security Best Practices

- Keep `client_secret` in environment variables or a secret manager — never embed secrets in client binaries.
- Always validate `state` and `iss` via `verify_callback()` before exchanging an authorization code.
