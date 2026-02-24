use crate::crypto::hash::{expand_bytes, sha256};
use crc32fast::Hasher;

pub const MAC_LEN: usize = 32;
pub const DEFAULT_MAX_CT_LEN: usize = 100_000;

pub fn crc32(data: &[u8]) -> u32 {
    let mut hasher = Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

pub fn frame_payload(ct: &[u8], tag: &[u8], pad_bytes: usize) -> Vec<u8> {
    if tag.len() != MAC_LEN {
        panic!("bad_tag_len");
    }

    let n = ct.len() as u32;
    let n_bytes = n.to_be_bytes();

    let mut framed = Vec::with_capacity(4 + ct.len() + tag.len() + pad_bytes);
    framed.extend_from_slice(&n_bytes);
    framed.extend_from_slice(ct);
    framed.extend_from_slice(tag);

    if pad_bytes > 0 {
        let seed = sha256(ct);
        let pad = expand_bytes(&seed, pad_bytes, b"PAD/");
        framed.extend_from_slice(&pad);
    }

    framed
}

pub fn unframe_payload(
    framed: &[u8],
    max_ct_len: usize,
) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    if framed.len() < 4 {
        return Err("framed too short");
    }

    let n = u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize;
    if n > max_ct_len {
        return Err("ct too long");
    }

    let tag_start = 4 + n;
    let tag_end = tag_start + MAC_LEN;

    if tag_end > framed.len() {
        return Err("framed does not contain full tag");
    }

    let ct = framed[4..4 + n].to_vec();
    let tag = framed[tag_start..tag_end].to_vec();

    Ok((ct, tag))
}

pub fn pack_plaintext(message: &str) -> Result<Vec<u8>, &'static str> {
    let payload = message.as_bytes();
    if payload.len() > 65535 {
        return Err("message_too_large");
    }

    let len_u16 = payload.len() as u16;
    let crc = crc32(payload);

    let mut out = Vec::with_capacity(6 + payload.len());
    out.extend_from_slice(&len_u16.to_be_bytes());
    out.extend_from_slice(&crc.to_be_bytes());
    out.extend_from_slice(payload);

    Ok(out)
}

pub fn unpack_plaintext(blob: &[u8]) -> Result<String, &'static str> {
    if blob.len() < 6 {
        return Err("blob too short");
    }

    let n = u16::from_be_bytes([blob[0], blob[1]]) as usize;
    let crc = u32::from_be_bytes([blob[2], blob[3], blob[4], blob[5]]);

    if blob.len() < 6 + n {
        return Err("blob missing payload");
    }

    let data = &blob[6..6 + n];
    if crc32(data) != crc {
        return Err("crc mismatch");
    }

    String::from_utf8(data.to_vec()).map_err(|_| "invalid utf8")
}
