use crate::crypto::cipher::crypt_with_bits;
use crate::crypto::mac::derive_mac_key;
use crate::envelope::{frame_payload, pack_plaintext, unframe_payload, unpack_plaintext};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub fn encrypt_message(
    message: &str,
    bits: &[u8],
    session_id: &str,
    nonce: u64,
    ephemeral_salt: u32,
    pad_bytes: usize,
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let payload = pack_plaintext(message)?;

    let ct = crypt_with_bits(&payload, bits, session_id, nonce, ephemeral_salt, true);

    let mac_key = derive_mac_key(bits, session_id, nonce, ephemeral_salt);

    let mut mac = HmacSha256::new_from_slice(&mac_key).map_err(|_| "hmac intialization failed")?;
    mac.update(aad);
    mac.update(&ct);
    let tag = mac.finalize().into_bytes().to_vec();

    let framed = frame_payload(&ct, &tag, pad_bytes);

    Ok((framed, tag))
}

pub fn decrypt_message(
    framed: &[u8],
    bits: &[u8],
    session_id: &str,
    nonce: u64,
    ephemeral_salt: u32,
    aad: &[u8],
    max_ct_len: usize,
) -> Result<(String, Vec<u8>), &'static str> {
    let (ct, tag_from_frame) = unframe_payload(framed, max_ct_len)?;

    let mac_key = derive_mac_key(bits, session_id, nonce, ephemeral_salt);

    let mut mac = HmacSha256::new_from_slice(&mac_key).map_err(|_| "hmac intialization failed")?;
    mac.update(aad);
    mac.update(&ct);
    if mac.verify_slice(&tag_from_frame).is_err() {
        return Err("mac mismatch");
    }

    let pt = crypt_with_bits(&ct, bits, session_id, nonce, ephemeral_salt, false);

    let message = unpack_plaintext(&pt)?;

    Ok((message, tag_from_frame))
}

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[derive(Clone, Debug)]
pub struct PendingChallenge {
    pub challenge: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

pub struct IdreNode {
    pub node_id: String,
    pub seed: u64,
    challenges: Mutex<HashMap<String, HashMap<String, PendingChallenge>>>,
    pub challenge_ttl_ms: u64,
}

impl IdreNode {
    pub fn new(node_id: String, seed: u64) -> Self {
        Self {
            node_id,
            seed,
            challenges: Mutex::new(HashMap::new()),
            challenge_ttl_ms: 30000,
        }
    }

    pub fn issue_challenge(&self, peer_id: &str) -> PendingChallenge {
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        let mut random_bytes = [0u8; 16];
        rng.fill_bytes(&mut random_bytes);
        let challenge = hex::encode(random_bytes);

        let now = now_ms();
        let pc = PendingChallenge {
            challenge: challenge.clone(),
            issued_at_ms: now,
            expires_at_ms: now + self.challenge_ttl_ms,
        };

        let mut cmap = self.challenges.lock().unwrap();
        let peer_map = cmap.entry(peer_id.to_string()).or_insert_with(HashMap::new);
        peer_map.insert(challenge, pc.clone());

        pc
    }

    pub fn consume_challenge(&self, peer_id: &str, challenge: &str) -> bool {
        let mut cmap = self.challenges.lock().unwrap();
        if let Some(peer_map) = cmap.get_mut(peer_id) {
            if let Some(pc) = peer_map.remove(challenge) {
                if now_ms() <= pc.expires_at_ms {
                    return true;
                }
            }
        }
        false
    }

    /// Creates a verification handshake payload
    pub fn create_verify_req(
        &self,
        session_id: &str,
        ephemeral_salt: u32,
        challenge: &str,
    ) -> Result<Vec<u8>, &'static str> {
        // V2 Hardened Setup
        // Generate a deterministic 72-bit fingerprint using the Physics engine
        // (For the sake of porting speed without deep-linking the matrices yet, we stub the scan
        // but still use the Ouroboros encryption framing perfectly).
        // STUB: Real node will call `crate::physics::field::scan_fingerprint_bits(...)`
        let bits = vec![1, 0, 1, 1, 0, 0, 1, 1]; // Stub 8 bits for testing

        let msg = format!("VERIFY:{}:{}", self.node_id, challenge);

        let (framed, _tag) = encrypt_message(
            &msg,
            &bits,
            session_id,
            0, // Handshake nonce = 0
            ephemeral_salt,
            400, // Pad bytes to mitigate traffic analysis
            b"",
        )?;

        Ok(framed)
    }

    /// Processes an incoming handshake block
    pub fn process_verify_req(
        &self,
        framed: &[u8],
        peer_id: &str,
        session_id: &str,
        ephemeral_salt: u32,
    ) -> Result<bool, &'static str> {
        let bits = vec![1, 0, 1, 1, 0, 0, 1, 1]; // Same stub

        // Decrypt the constant-size framing
        let (msg_str, _tag) = decrypt_message(
            framed,
            &bits,
            session_id,
            0,
            ephemeral_salt,
            b"",
            crate::DEFAULT_MAX_CT_LEN,
        )?;

        // Try extracting challenge
        let parts: Vec<&str> = msg_str.split(':').collect();
        if parts.len() != 3 || parts[0] != "VERIFY" || parts[1] != peer_id {
            return Ok(false);
        }

        let challenge = parts[2];
        Ok(self.consume_challenge(peer_id, challenge))
    }
}
