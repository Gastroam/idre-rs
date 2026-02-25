import hmac
import struct
import hashlib
from typing import List, Optional, Tuple
from core.neural_codec import NeuralCodec
from core.kdf import kdf, encode_u64, encode_str
try:
    from core.physics_v12 import (
        compute_block_salt,
        derive_keystream_and_permutation,
        inverse_permute,
        permute,
        xor_bytes,
    )
except Exception:
    from core.physics_v12 import (
        compute_block_salt,
        derive_keystream_and_permutation,
        inverse_permute,
        permute,
        xor_bytes,
    )

def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()



def crypt_with_bits(
    *, 
    framed: List[int], 
    b_key: bytes,
    session_id: str, 
    nonce: int, 
    ephemeral_salt: int,
    msg_seq: int = 0,
    encrypt: bool
) -> List[int]:
    """
    Core IDRE Stream Cipher logic (XOR + Permutation).

    Fix 1: Uses b_key (pepper-derived root key) instead of raw bits.
    Fix 2: msg_seq is bound into per-block salt derivation.
    """
    block_size = 32

    if encrypt:
        pt = list(framed)
        while len(pt) % block_size != 0:
            pt.append(0)
        out: List[int] = []
        for idx in range(len(pt) // block_size):
            chunk = pt[idx * block_size : (idx + 1) * block_size]
            salt = compute_block_salt(b_key, session_id, nonce, ephemeral_salt, msg_seq, idx)
            k_t, pi_t = derive_keystream_and_permutation(salt, block_size)
            out.extend(xor_bytes(permute(chunk, pi_t), k_t))
        return out

    # Decrypt
    ct = list(framed)
    if len(ct) % block_size != 0:
        ct = ct[: (len(ct) // block_size) * block_size]
    out = []
    for idx in range(len(ct) // block_size):
        chunk = ct[idx * block_size : (idx + 1) * block_size]
        salt = compute_block_salt(b_key, session_id, nonce, ephemeral_salt, msg_seq, idx)
        k_t, pi_t = derive_keystream_and_permutation(salt, block_size)
        out.extend(inverse_permute(xor_bytes(chunk, k_t), pi_t))
    return out

def derive_mac_key(
    *, 
    b_key: bytes,
    session_id: str, 
    nonce: int, 
    ephemeral_salt: int,
    msg_seq: int = 0,
) -> bytes:
    """Derive session+packet specific MAC key from B_key.

    Binds all inputs that affect accept/reject: b_key, session_id,
    nonce, ephemeral_salt, msg_seq. Uses canonical kdf().
    """
    return kdf(
        b"IDRE/MACKEY/v1",
        b_key,
        session_id.encode("utf-8"),
        encode_u64(nonce),
        encode_u64(ephemeral_salt),
        encode_u64(msg_seq),
    )

def encrypt_stream(
    data: bytes,
    *,
    b_key: bytes,
    session_id: str,
    nonce: int,
    ephemeral_salt: int,
    msg_seq: int = 0,
    pad_bytes: int = 0,
    max_bytes: int = 65535,
    codec: Optional[NeuralCodec] = None,
    injected_packets: Optional[List[bytes]] = None,
) -> List[int]:
    """
    High-level encryption pipeline:
    1. Neural Compress (Optional)
    2. Framing (Length + Data)
    3. Padding
    4. Encryption (crypt_with_bits)
    """
    # 1. Compress / Inject
    if codec:
        data = codec.encode(data, injected_packets=list(injected_packets or []))
        
    if len(data) > max_bytes:
        raise ValueError("plaintext_too_large")

    # 2. Frame
    blob = struct.pack(">I", int(len(data))) + data
    
    # 3. Pad (deterministic, derived from b_key + nonce + msg_seq)
    pt = [b for b in blob]
    if pad_bytes > 0:
        current_len = len(pt)
        if current_len < pad_bytes:
            padding_needed = pad_bytes - current_len
            pad_seed = kdf(b"IDRE/PAD/v1", b_key, encode_u64(nonce), encode_u64(msg_seq))
            pad_stream = bytearray()
            counter = 0
            while len(pad_stream) < padding_needed:
                pad_stream.extend(hashlib.sha256(b"PADSTREAM/" + pad_seed + counter.to_bytes(4, "big")).digest())
                counter += 1
            pt.extend(list(pad_stream[:padding_needed]))
            
    return crypt_with_bits(framed=pt, b_key=b_key, session_id=session_id, nonce=nonce, ephemeral_salt=ephemeral_salt, msg_seq=msg_seq, encrypt=True)

def decrypt_stream(
    payload: List[int],
    *,
    b_key: bytes,
    session_id: str,
    nonce: int,
    ephemeral_salt: int,
    msg_seq: int = 0,
    codec: Optional[NeuralCodec] = None,
) -> Tuple[Optional[bytes], str, List[bytes]]:
    """
    High-level decryption pipeline:
    1. Decrypt (crypt_with_bits)
    2. Unframe (Read Len)
    3. Neural Decompress (Optional)
    Returns: (blob, reason, acks)
    """
    pt = crypt_with_bits(framed=payload, b_key=b_key, session_id=session_id, nonce=nonce, ephemeral_salt=ephemeral_salt, msg_seq=msg_seq, encrypt=False)
    
    if len(pt) < 4:
        return None, "payload_too_short", []
    
    data_bytes = bytes(pt)
    try:
        data_len = struct.unpack(">I", data_bytes[:4])[0]
    except Exception:
        return None, "bad_framing", []

    if data_len > len(data_bytes) - 4:
        return None, "truncated_payload", []
        
    actual_data = data_bytes[4 : 4 + data_len]
    
    acks = []
    if codec:
        try:
            actual_data, acks = codec.decode(actual_data)
        except Exception:
            return None, "codec_error", []
            
    return actual_data, "ok", acks

def seal_stream(
    data: bytes,
    *,
    b_key: bytes,
    session_id: str,
    nonce: int,
    ephemeral_salt: int,
    msg_seq: int = 0,
    pad_bytes: int = 0,
    aad: bytes = b"",
    max_bytes: int = 65535,
    codec: Optional[NeuralCodec] = None,
    injected_packets: Optional[List[bytes]] = None,
) -> List[int]:
    """
    Full Encrypt + Envelope:
    [Ver(1)] [Nonce(8)] [Salt(8)] [EncryptedStream] [MAC(32)]
    """
    ct_ints = encrypt_stream(
        data,
        b_key=b_key,
        session_id=session_id,
        nonce=nonce,
        ephemeral_salt=ephemeral_salt,
        msg_seq=msg_seq,
        pad_bytes=pad_bytes,
        max_bytes=max_bytes,
        codec=codec,
        injected_packets=list(injected_packets or []),
    )
    
    key = derive_mac_key(
        b_key=b_key, 
        session_id=session_id, 
        nonce=nonce, 
        ephemeral_salt=ephemeral_salt,
        msg_seq=msg_seq,
    )
    
    if aad:
        hargs = bytearray()
        hargs.extend(aad)
        hargs.extend(bytes(ct_ints))
        mac = context_hmac(key, hargs)
    else:
        mac = context_hmac(key, bytes(ct_ints))

    out = [1] 
    out.extend([b for b in struct.pack(">Q", int(nonce))])
    out.extend([b for b in struct.pack(">Q", int(ephemeral_salt))])
    out.extend(ct_ints)
    out.extend([b for b in mac])
    return out

def open_stream(
    payload: List[int],
    *,
    b_key: bytes,
    session_id: str,
    nonce: int,
    ephemeral_salt: int,
    msg_seq: int = 0,
    aad: bytes = b"",
    codec: Optional[NeuralCodec] = None,
) -> Tuple[Optional[bytes], str, List[bytes], bytes]:
    """
    Full Decrypt + Envelope Check:
    Verifies MAC, Decrypts, Decompresses.
    Returns the MAC 'tag' used for verification to allow chain updates.
    """
    if len(payload) < 1 + 8 + 8 + 32:
        return None, "payload_too_short", [], b""
        
    if payload[0] != 1:
        return None, "bad_version", [], b""
        
    mac_len = 32
    ct_len = len(payload) - 1 - 8 - 8 - mac_len
    if ct_len < 0:
        return None, "payload_too_short", [], b""
        
    received_mac_ints = payload[-mac_len:]
    received_mac = bytes(received_mac_ints)
    ct_ints = payload[1+8+8 : 1+8+8+ct_len]
    
    key = derive_mac_key(
        b_key=b_key, 
        session_id=session_id, 
        nonce=nonce, 
        ephemeral_salt=ephemeral_salt,
        msg_seq=msg_seq,
    )
    
    if aad:
        hargs = bytearray()
        hargs.extend(aad)
        hargs.extend(bytes(ct_ints))
        expected_mac = context_hmac(key, hargs)
    else:
        expected_mac = context_hmac(key, bytes(ct_ints))
        
    if not hmac.compare_digest(received_mac, expected_mac):
        return None, "mac_mismatch", [], b""
        
    pt, reason, acks = decrypt_stream(
        ct_ints,
        b_key=b_key,
        session_id=session_id,
        nonce=nonce,
        ephemeral_salt=ephemeral_salt,
        msg_seq=msg_seq,
        codec=codec
    )
    
    return pt, reason, acks, received_mac

def context_hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()

