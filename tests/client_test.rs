use std::collections::HashMap;
use trustportidentity_identity::{
    generate_nonce, generate_pkce, generate_state, Client, Config, IdentityError,
};

#[test]
fn pkce_and_callback_verification() {
    let pkce = generate_pkce().unwrap();
    assert!(pkce.code_verifier.len() >= 43);
    assert!(pkce.code_challenge.len() >= 43);
    assert_eq!(pkce.method, "S256");

    let state = generate_state().unwrap();
    let nonce = generate_nonce().unwrap();

    let mut cfg = Config::new("https://id.trustportidentity.com/", "client_123");
    cfg.redirect_uri = "https://app.example.com/callback".into();
    let client = Client::new(cfg).unwrap();

    let auth_url = client
        .build_authorization_url(Some(&state), Some(&nonce), Some(&pkce.code_challenge), None)
        .unwrap();
    assert!(auth_url.starts_with("https://id.trustportidentity.com/oauth/authorize?"));
    assert!(auth_url.contains("code_challenge_method=S256"));

    let mut params = HashMap::new();
    params.insert("code".into(), "auth_code_1".into());
    params.insert("state".into(), state.clone());
    params.insert("iss".into(), "https://id.trustportidentity.com".into());

    let code = client.verify_callback(&params, Some(&state)).unwrap();
    assert_eq!(code, "auth_code_1");

    params.insert("state".into(), "wrong".into());
    assert_eq!(
        client.verify_callback(&params, Some(&state)),
        Err(IdentityError::StateMismatch)
    );
}
