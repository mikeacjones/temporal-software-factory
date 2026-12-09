//! Cryptographic helpers backed by `aws-lc-rs` (ADR-0010).

use aws_lc_rs::digest::{SHA256, digest};

/// Compute lowercase hexadecimal SHA-256 digest of `bytes` using `aws-lc-rs`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let sum = digest(&SHA256, bytes);
    let mut out = String::with_capacity(sum.as_ref().len() * 2);
    for byte in sum.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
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
