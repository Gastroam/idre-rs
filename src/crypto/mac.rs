use crate::crypto::hash::sha256;

/// Derive the session-specific MAC key from the Field Fingerprint bits.
/// Matches python `derive_mac_key`.
pub fn derive_mac_key(bits: &[u8], session_id: &str, nonce: u64, ephemeral_salt: u32) -> [u8; 32] {
    let mut bits_bytes = Vec::with_capacity(bits.len());
    for &b in bits {
        bits_bytes.push(b & 1);
    }

    let ctx = format!("{}:{}:{}", session_id, ephemeral_salt, nonce);

    let mut payload = Vec::new();
    payload.extend_from_slice(b"MACKEY/");
    payload.extend_from_slice(&bits_bytes);
    payload.extend_from_slice(b":");
    payload.extend_from_slice(ctx.as_bytes());

    sha256(&payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_mac_key() {
        let bits = vec![1, 0, 1, 1, 0];
        let mac_key = derive_mac_key(&bits, "SESSION123", 42, 9999);
        assert_eq!(mac_key.len(), 32);
    }
}
