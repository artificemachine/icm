//! Secret redaction for text before ICM stores it.
//!
//! Every SQLite write path (memories, transcript messages, facts) passes its
//! text through [`redact_secrets`], so a secret pasted into a session never
//! reaches the database or its backups. Each match becomes
//! `[redacted:<kind>]`; for a `key = value` or `Authorization: Bearer` shape
//! only the value is replaced, so the stored text keeps its meaning.
//!
//! The list is deliberately small and specific: a false positive silently
//! corrupts a memory, so ordinary prose and code must pass unchanged.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

/// One secret shape. `keep` is the number of leading capture groups kept
/// verbatim before the marker (0 = the whole match is replaced).
struct Pattern {
    kind: &'static str,
    regex: Regex,
    keep: usize,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    let pattern = |kind, source: &str, keep| Pattern {
        kind,
        regex: Regex::new(source).expect("redaction pattern compiles"),
        keep,
    };
    // Order matters: a block or a more specific prefix runs before a shape
    // that would also match part of it (`sk-ant-` before `sk-`).
    vec![
        pattern(
            "private-key",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
            0,
        ),
        pattern("anthropic-key", r"\bsk-ant-[A-Za-z0-9_-]{20,}", 0),
        pattern("openai-key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}", 0),
        pattern(
            "github-token",
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})",
            0,
        ),
        pattern("gitlab-token", r"\bglpat-[A-Za-z0-9_-]{20,}", 0),
        pattern("aws-access-key", r"\bAKIA[0-9A-Z]{16}\b", 0),
        pattern("slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}", 0),
        pattern(
            "bearer-token",
            r"(?i)(authorization:\s*bearer\s+)[A-Za-z0-9._~+/-]+=*",
            1,
        ),
        pattern(
            "assignment",
            r#"(?i)(\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)(?:\s*=\s*|\s*:\s+)["']?)[^\s"']{4,}"#,
            1,
        ),
    ]
});

/// Replace every recognised secret in `text` with `[redacted:<kind>]`.
///
/// Returns the input unchanged and unallocated when nothing matches.
pub fn redact_secrets(text: &str) -> Cow<'_, str> {
    let mut current = Cow::Borrowed(text);
    for pattern in PATTERNS.iter() {
        if !pattern.regex.is_match(&current) {
            continue;
        }
        let replaced = pattern
            .regex
            .replace_all(&current, |caps: &regex::Captures<'_>| {
                let kept: String = (1..=pattern.keep)
                    .filter_map(|i| caps.get(i).map(|m| m.as_str()))
                    .collect();
                format!("{kept}[redacted:{}]", pattern.kind)
            })
            .into_owned();
        current = Cow::Owned(replaced);
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    // Fixtures are assembled at run time so that no literal credential-shaped
    // string sits in the source for a secret scanner to flag.
    fn fake(prefix: &str, body: char, len: usize) -> String {
        format!("{prefix}{}", body.to_string().repeat(len))
    }

    #[test]
    fn redacts_provider_keys() {
        let cases = [
            (fake("sk-ant-", 'a', 40), "anthropic-key"),
            (fake("sk-", 'b', 40), "openai-key"),
            (fake("ghp_", 'c', 36), "github-token"),
            (fake("glpat-", 'd', 20), "gitlab-token"),
            (fake("AKIA", 'E', 16), "aws-access-key"),
            (fake("xoxb-", '1', 24), "slack-token"),
        ];
        for (secret, kind) in cases {
            let text = format!("use {secret} here");
            let out = redact_secrets(&text);
            assert!(!out.contains(&secret), "{kind} not redacted: {out}");
            assert_eq!(out, format!("use [redacted:{kind}] here"));
        }
    }

    #[test]
    fn redacts_bearer_and_assignments() {
        let token = fake("", 'z', 32);
        let header = format!("Authorization: Bearer {token}");
        let out = redact_secrets(&header);
        assert_eq!(out, "Authorization: Bearer [redacted:bearer-token]");

        for key in ["password", "api_key", "token", "secret"] {
            for sep in ["=", ": "] {
                let value = fake("v", 'q', 12);
                let line = format!("{key}{sep}{value} next");
                let out = redact_secrets(&line);
                assert_eq!(
                    out,
                    format!("{key}{sep}[redacted:assignment] next"),
                    "{key}{sep}"
                );
            }
        }
    }

    #[test]
    fn redacts_private_key_blocks() {
        let block = format!(
            "-----BEGIN {k}-----\n{}\n-----END {k}-----",
            fake("", 'M', 64),
            k = "RSA PRIVATE KEY"
        );
        let text = format!("before\n{block}\nafter");
        let out = redact_secrets(&text);
        assert_eq!(out, "before\n[redacted:private-key]\nafter");
    }

    #[test]
    fn leaves_plain_text_unchanged() {
        for text in [
            "Decided to use SQLite with FTS5 for transcripts.",
            "fn token_count(s: &str) -> usize { s.len() / 4 }",
            "The password field stays empty on purpose.",
            "skip-list and sk8 are not keys",
        ] {
            assert!(
                matches!(redact_secrets(text), Cow::Borrowed(_)),
                "changed: {text}"
            );
        }
    }

    #[test]
    fn large_input_without_secrets_is_returned_unchanged() {
        let text = "plain words and numbers 12345 ".repeat(35_000);
        assert!(text.len() > 1_000_000);
        assert!(matches!(redact_secrets(&text), Cow::Borrowed(_)));
    }
}
