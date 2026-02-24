use crate::crypto::hash::{expand_bytes, sha256};

pub fn compute_block_salt(bits: &[u8], session_id: &str, block_index: usize) -> [u8; 32] {
    let mut bitstring = String::with_capacity(bits.len());
    for &b in bits {
        if (b & 1) == 1 {
            bitstring.push('1');
        } else {
            bitstring.push('0');
        }
    }
    let raw = format!("{}:{}:{}", bitstring, session_id, block_index);
    sha256(raw.as_bytes())
}

pub fn derive_keystream_and_permutation(salt: &[u8], block_len: usize) -> (Vec<u8>, Vec<usize>) {
    let ks = expand_bytes(salt, block_len, b"K/");

    let mut ranks = Vec::with_capacity(block_len);
    for i in 0..block_len {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"P/");
        payload.extend_from_slice(salt);
        payload.extend_from_slice(&(i as u16).to_be_bytes()); // Python uses i.to_bytes(2, "big")

        let r = sha256(&payload);
        ranks.push((r, i));
    }

    ranks.sort_by(|a, b| a.0.cmp(&b.0));

    let pi_t: Vec<usize> = ranks.into_iter().map(|(_, idx)| idx).collect();

    (ks, pi_t)
}

pub fn permute(block: &[u8], pi_t: &[usize]) -> Vec<u8> {
    pi_t.iter().map(|&i| block[i]).collect()
}

pub fn inverse_permute(block: &[u8], pi_t: &[usize]) -> Vec<u8> {
    let mut out = vec![0u8; pi_t.len()];
    for (i, &target) in pi_t.iter().enumerate() {
        out[target] = block[i];
    }
    out
}

pub fn crypt_with_bits(
    framed: &[u8],
    bits: &[u8],
    session_id: &str,
    nonce: u64,
    ephemeral_salt: u32,
    encrypt: bool,
) -> Vec<u8> {
    let block_size = 32;
    let combined_session_str = format!("{}:{}:{}", session_id, ephemeral_salt, nonce);

    if encrypt {
        let mut pt = framed.to_vec();
        while pt.len() % block_size != 0 {
            pt.push(0);
        }

        let mut out = Vec::with_capacity(pt.len());
        let num_blocks = pt.len() / block_size;

        for idx in 0..num_blocks {
            let chunk = &pt[idx * block_size..(idx + 1) * block_size];
            let salt = compute_block_salt(bits, &combined_session_str, idx);
            let (k_t, pi_t) = derive_keystream_and_permutation(&salt, block_size);

            let permuted = permute(chunk, &pi_t);
            for i in 0..block_size {
                out.push(permuted[i] ^ k_t[i]);
            }
        }
        out
    } else {
        let mut ct = framed.to_vec();
        if ct.len() % block_size != 0 {
            ct.truncate((ct.len() / block_size) * block_size);
        }

        let mut out = Vec::with_capacity(ct.len());
        let num_blocks = ct.len() / block_size;

        for idx in 0..num_blocks {
            let chunk = &ct[idx * block_size..(idx + 1) * block_size];
            let salt = compute_block_salt(bits, &combined_session_str, idx);
            let (k_t, pi_t) = derive_keystream_and_permutation(&salt, block_size);

            let mut xored = vec![0u8; block_size];
            for i in 0..block_size {
                xored[i] = chunk[i] ^ k_t[i];
            }

            let recovered = inverse_permute(&xored, &pi_t);
            out.extend_from_slice(&recovered);
        }
        out
    }
}
