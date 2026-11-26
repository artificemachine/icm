//! Secrets never reach the SQLite store (PLAN-icm-security-hardening,
//! Iterations 5 and 6).

use super::*;

// Built at run time so no credential-shaped literal sits in the source.
fn fake_github_token() -> String {
    format!("ghp_{}", "x".repeat(36))
}

#[test]
fn stored_memory_is_redacted() {
    let store = test_store();
    let token = fake_github_token();
    let mut memory = make_memory("redaction", &format!("deploy with {token} today"));
    memory.raw_excerpt = Some(format!("export GH_TOKEN={token}"));
    memory.keywords = vec![token.clone(), "deploy".into()];

    let id = store.store(memory).unwrap();
    let saved = store.get(&id).unwrap().unwrap();

    assert_eq!(saved.summary, "deploy with [redacted:github-token] today");
    let excerpt = saved.raw_excerpt.unwrap();
    assert!(
        !excerpt.contains(&token),
        "raw excerpt kept the token: {excerpt}"
    );
    assert!(!saved.keywords.contains(&token), "keywords kept the token");
}

#[test]
fn updated_memory_is_redacted() {
    let store = test_store();
    let id = store
        .store(make_memory("redaction", "nothing secret yet"))
        .unwrap();
    let mut memory = store.get(&id).unwrap().unwrap();
    let token = fake_github_token();
    memory.summary = format!("now it holds {token}");

    store.update(&memory).unwrap();
    store.cache_clear();
    let saved = store.get(&id).unwrap().unwrap();

    assert_eq!(saved.summary, "now it holds [redacted:github-token]");
}

#[test]
fn fts_cannot_find_the_secret() {
    let store = test_store();
    let token = fake_github_token();
    store
        .store(make_memory("redaction", &format!("the token is {token}")))
        .unwrap();

    let hits = store.search_fts(&token, 10).unwrap();
    assert!(hits.is_empty(), "the raw token is searchable: {hits:?}");
    let markers = store.search_fts("redacted", 10).unwrap();
    assert_eq!(markers.len(), 1, "the redaction marker is not indexed");
}
