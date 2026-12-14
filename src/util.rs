//! Small helpers shared across modules: time, randomness, hashing, encodings.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

/// Current unix time in whole seconds.
pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Fill a fresh buffer with OS randomness.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("OS randomness is unavailable");
    buf
}

/// Random identifier / token, `N` bytes of entropy, base64url without padding.
pub fn random_token<const N: usize>() -> String {
    b64_encode(&random_bytes::<N>())
}

/// Random lowercase hex string from `N` random bytes.
pub fn random_hex<const N: usize>() -> String {
    hex(&random_bytes::<N>())
}

pub fn b64_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode base64url (padding tolerated, since some clients add it).
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Constant-time string comparison (both sides are hashed first so lengths do not leak).
pub fn secret_eq(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    let mut diff = 0u8;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Identifiers that end up in file paths (version, target, symbol file name) must be boring.
pub fn is_path_component(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'+'))
}

/// Truncate to at most `max` bytes on a char boundary.
pub fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_components_reject_traversal() {
        assert!(is_path_component("4.6.0", 64));
        assert!(is_path_component("x86_64-pc-windows-msvc", 64));
        assert!(!is_path_component("..", 64));
        assert!(!is_path_component("a/b", 64));
        assert!(!is_path_component("a\\b", 64));
        assert!(!is_path_component("", 64));
        assert!(!is_path_component(&"a".repeat(65), 64));
    }

    #[test]
    fn secret_eq_compares_content() {
        assert!(secret_eq("abc", "abc"));
        assert!(!secret_eq("abc", "abd"));
        assert!(!secret_eq("abc", "abcd"));
    }

    #[test]
    fn base64url_roundtrip_and_padding_tolerance() {
        let t = random_token::<32>();
        assert_eq!(t.len(), 43);
        assert_eq!(b64_decode(&t).unwrap().len(), 32);
        assert_eq!(b64_decode("AAAA=").unwrap(), vec![0, 0, 0]);
        assert!(b64_decode("not base64!").is_none());
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate("héllo", 2), "h");
        assert_eq!(truncate("abc", 10), "abc");
    }
}
