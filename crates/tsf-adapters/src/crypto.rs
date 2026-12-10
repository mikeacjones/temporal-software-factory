//! Cryptographic helpers backed by `aws-lc-rs` (ADR-0010).

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;
use zeroize::Zeroizing;

/// Compute lowercase hexadecimal SHA-256 digest of `bytes` using `aws-lc-rs`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let sum = digest(&SHA256, bytes);
    hex_encode(sum.as_ref())
}

/// Compute a GitHub `X-Hub-Signature-256` header value (`sha256=<hex>`) over raw webhook bytes
/// using `aws-lc-rs` HMAC-SHA256.
pub fn compute_github_webhook_signature(secret: &[u8], payload: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, payload);
    format!("sha256={}", hex_encode(tag.as_ref()))
}

/// Constant-time verification of a GitHub `X-Hub-Signature-256` header against raw payload bytes
/// using `aws_lc_rs::hmac::verify` (ADR-0004).
pub fn verify_github_webhook_signature(
    secret: &[u8],
    payload: &[u8],
    signature_header: &str,
) -> bool {
    let Some(hex_tag) = signature_header.trim().strip_prefix("sha256=") else {
        return false;
    };
    let Some(raw_tag) = hex_decode(hex_tag) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::verify(&key, payload, &raw_tag).is_ok()
}

/// Verify raw webhook bytes against all configured per-owner GitHub App webhook secrets,
/// returning every owner key whose secret validates `signature_header` (evaluating all
/// entries without short-circuiting).
pub fn matching_webhook_secret_owners(
    secrets: &[(String, Zeroizing<Vec<u8>>)],
    payload: &[u8],
    signature_header: &str,
) -> Vec<String> {
    let mut matched = Vec::new();
    for (owner, secret) in secrets {
        if verify_github_webhook_signature(secret.as_slice(), payload, signature_header) {
            matched.push(owner.clone());
        }
    }
    matched
}

/// Verify raw webhook bytes against all configured per-owner GitHub App webhook secrets,
/// returning the first matching owner key if any secret validates `signature_header`.
pub fn verify_webhook_signature_across_secrets(
    secrets: &[(String, Zeroizing<Vec<u8>>)],
    payload: &[u8],
    signature_header: &str,
) -> Option<String> {
    matching_webhook_secret_owners(secrets, payload, signature_header)
        .into_iter()
        .next()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let (chunks, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &[hi_b, lo_b] in chunks {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::sha256_hex;

    #[test]
    fn sha256_hex_matches_known_nist_test_vector() {
        // Known SHA-256("abc") test vector
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
