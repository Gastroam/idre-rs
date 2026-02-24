use sha2::{Digest, Sha256};

/// Computes a standard SHA-256 hash
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Expands a seed into a larger deterministic byte array using chained SHA-256 hashes.
/// Equivalent to `_expand_bytes` in physics_v12.py.
pub fn expand_bytes(seed: &[u8], n: usize, domain: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let mut counter: u32 = 0;
    while out.len() < n {
        let mut hasher = Sha256::new();
        hasher.update(domain);
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        let hash_chunk = hasher.finalize();
        out.extend_from_slice(&hash_chunk);
        counter += 1;
    }
    out.truncate(n);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256() {
        let h = sha256(b"test");
        assert_eq!(h.len(), 32);
    }

    #[test]
    fn test_expand_bytes() {
        let expanded = expand_bytes(b"seed", 100, b"DOMAIN/");
        assert_eq!(expanded.len(), 100);
    }
}
