from __future__ import annotations

import hashlib
from typing import List, Optional, Tuple

import numpy as np

from .kdf import kdf, encode_u64, encode_u32, encode_str


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _expand_bytes(seed: bytes, n: int, domain: bytes) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < int(n):
        out.extend(_sha256(domain + seed + counter.to_bytes(4, "big")))
        counter += 1
    return bytes(out[: int(n)])


def derive_locked_plane(dims: int, domain: bytes = b"MTI/HIVE/V12/PLANE") -> Tuple[np.ndarray, np.ndarray]:
    """Deterministic integer plane basis (u, w). Pure Integer Geometry."""
    dims = int(dims)
    if dims < 1:
        raise ValueError("dims must be >= 1")
    if dims == 1:
        return np.array([1], dtype=np.int64), np.array([1], dtype=np.int64)

    seed = _sha256(bytes(domain) + dims.to_bytes(4, "big", signed=False))
    
    u_bytes = _expand_bytes(seed, dims * 2, b"U/")
    w_bytes = _expand_bytes(seed, dims * 2, b"W/")
    
    u = np.zeros(dims, dtype=np.int64)
    w = np.zeros(dims, dtype=np.int64)
    for i in range(dims):
        # Signed 8-bit mapping [-127, 127]
        u[i] = (int.from_bytes(u_bytes[i*2:i*2+2], "big", signed=False) % 255) - 127
        w[i] = (int.from_bytes(w_bytes[i*2:i*2+2], "big", signed=False) % 255) - 127
        
    return u, w

def seeded_unit_vector(seed_int: int, dims: int, domain: bytes = b"MTI/HIVE/V12/ANCHOR") -> np.ndarray:
    """Deterministic integer vector derived from (seed_int, dims)."""
    seed_int = int(seed_int)
    dims = int(dims)
    if dims < 1:
        raise ValueError("dims must be >= 1")
    seed = _sha256(bytes(domain) + seed_int.to_bytes(8, "big", signed=False) + dims.to_bytes(4, "big", signed=False))
    
    v_bytes = _expand_bytes(seed, dims * 2, b"V/")
    v = np.zeros(dims, dtype=np.int64)
    for i in range(dims):
        v[i] = (int.from_bytes(v_bytes[i*2:i*2+2], "big", signed=False) % 255) - 127
        
    if np.sum(np.abs(v)) == 0:
        v[0] = 1
    return v

def packbits(bits: List[int]) -> bytes:
    """Pack a list of 0/1 ints into bytes, MSB-first, zero-padded tail.

    Example: [1,0,1,1,0,0,0,1] -> 0xB1
    Deterministic order — must match Rust implementation exactly.
    """
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            if i + j < len(bits) and bits[i + j]:
                byte |= 1 << (7 - j)
        out.append(byte)
    return bytes(out)


def scan_fingerprint_bits(
    *,
    weights: np.ndarray,
    bias: float,
    u: np.ndarray,
    w: np.ndarray,
    n_angles: int = 72,
    threshold_p: int = 1,
    threshold_q: int = 2,
    network_id: bytes = b"IDRE-DEFAULT",
    unfolding_matrix: Optional[np.ndarray] = None,
) -> List[int]:
    """Field fingerprint scan using discrete integer probes on the basis plane.

    Parameters removed (Fix 5): tau, scan_resolution (were accepted but never used).
    Parameters changed (Fix 4): threshold replaced by threshold_p / threshold_q rational.
    Parameters added (Fix 3): network_id for deployment-bound probe derivation.
    Fix 6: all dot products cast to Python int to prevent np.int64 overflow.
    """
    ww = np.asarray(weights, dtype=np.int64).reshape(-1)
    uu = np.asarray(u, dtype=np.int64).reshape(-1)
    ww2 = np.asarray(w, dtype=np.int64).reshape(-1)
    dims = len(ww)

    if unfolding_matrix is not None:
        uu = np.dot(uu, unfolding_matrix)
        ww2 = np.dot(ww2, unfolding_matrix)

    # Fix 6: cast to Python int (arbitrary precision) to avoid int64 overflow
    x = int(np.dot(uu.astype(object), ww.astype(object)))
    y = int(np.dot(ww2.astype(object), ww.astype(object)))
    bias_int = int(bias)

    resps = []
    for i in range(n_angles):
        # Fix 3: bind probe coefficients to deployment domain
        h = hashlib.sha256(
            b"PROBE/" + bytes(network_id) + dims.to_bytes(4, "big") + i.to_bytes(4, "big")
        ).digest()
        a = (int.from_bytes(h[:4], "big") % 21) - 10
        b = (int.from_bytes(h[4:8], "big") % 21) - 10
        if a == 0 and b == 0:
            a = 1

        # Fix 6: all arithmetic in Python int (safe, no overflow)
        resp = int(a) * x + int(b) * y + bias_int
        resps.append(resp)

    max_resp = max(resps)
    if max_resp <= 0:
        return [0] * n_angles

    # Fix 4: rational threshold — no floats
    threshold_val = (max_resp * int(threshold_p)) // int(threshold_q)

    bits = [1 if r > threshold_val else 0 for r in resps]
    return bits


def derive_locked_planes(dims: int, n_planes: int) -> List[Tuple[np.ndarray, np.ndarray]]:
    n_planes = int(n_planes)
    if n_planes < 1:
        raise ValueError("n_planes must be >= 1")
    planes: List[Tuple[np.ndarray, np.ndarray]] = []
    for i in range(n_planes):
        planes.append(derive_locked_plane(int(dims), domain=b"MTI/HIVE/V12/PLANE/" + i.to_bytes(2, "big")))
    return planes


def compute_block_salt(
    b_key: bytes, session_id: str,
    nonce: int, ephemeral_salt: int,
    msg_seq: int, block_index: int
) -> bytes:
    """Derive per-block salt from B_key with full input binding.

    All values that affect key selection are bound here:
    b_key, session_id, nonce, ephemeral_salt, msg_seq, block_index.
    Uses canonical kdf() to prevent ambiguous-concat.
    """
    return kdf(
        b"IDRE/SALT/v1",
        b_key,
        session_id.encode("utf-8"),
        encode_u64(nonce),
        encode_u64(ephemeral_salt),
        encode_u64(msg_seq),
        encode_u32(block_index),
    )


def derive_keystream_and_permutation(salt: bytes, block_len: int) -> Tuple[List[int], List[int]]:
    """Derive (keystream bytes, permutation indices) from a per-block salt."""
    block_len = int(block_len)
    ks = _expand_bytes(bytes(salt), block_len, b"K/")
    k_t = [int(b) & 0xFF for b in ks]

    # Use a per-position rank to avoid tie-heavy permutations.
    ranks = []
    for i in range(block_len):
        r = _sha256(b"P/" + bytes(salt) + i.to_bytes(2, "big"))
        ranks.append((r, i))
    ranks.sort(key=lambda x: x[0])
    pi_t = [i for _r, i in ranks]
    return k_t, pi_t


def permute(block: List[int], pi_t: List[int]) -> List[int]:
    return [int(block[i]) & 0xFF for i in pi_t]


def inverse_permute(block: List[int], pi_t: List[int]) -> List[int]:
    out = [0] * len(pi_t)
    for i, target in enumerate(pi_t):
        out[int(target)] = int(block[i]) & 0xFF
    return out


def xor_bytes(a: List[int], b: List[int]) -> List[int]:
    return [(int(x) ^ int(y)) & 0xFF for x, y in zip(a, b)]
