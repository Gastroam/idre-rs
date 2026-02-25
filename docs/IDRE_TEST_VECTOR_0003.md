# IDRE — Test Vector 0003 (Canonical KDF & Encoding Primitives)

**Status**: Validated (Phase 2 Hardening)
**Purpose**: Golden reference outputs for cross-implementation verification (Python ↔ Rust).

---

## 1. `packbits` (MSB-first, 8-bits-per-byte)

| Input Bits | Expected Hex | Notes |
|:---|:---|:---|
| `[1,0,1,1,0,0,0,1]` | `b1` | 8 bits → 1 byte |
| `[1,1,1,0,1]` | `e8` | 5 bits → 1 byte (zero-padded tail) |
| `[0]*72` | `000000000000000000` | 72 zeros → 9 bytes |

## 2. `kdf(domain, *parts)` — Canonical Domain-Separated KDF

`H = SHA-256(domain || encode_bytes(p0) || encode_bytes(p1) || ...)`

Where `encode_bytes(b) = [u32_be(len(b))] || b`

| Domain | Parts | Expected SHA-256 |
|:---|:---|:---|
| `IDRE/TEST/v1` | `hello`, `world` | `e3161ad1a544360169ec11b3f6df200f342874601cd72f86cc6d25825029a08b` |
| `IDRE/TEST/v1` | `hellow`, `orld` | `fba99e0b865020af90e37054080e710bb08445c7c90724537c20e2181eab0c17` |

> These MUST differ — proves length-prefixing prevents ambiguous concatenation.

## 3. `compute_block_salt(b_key, session_id, nonce, eph_salt, msg_seq, block_index)`

Domain: `IDRE/SALT/v1`

| b_key | session_id | nonce | eph_salt | msg_seq | block_idx | Expected |
|:---|:---|:---|:---|:---|:---|:---|
| `00*32` | `test-session` | 12345 | 999 | 1 | 0 | `ba2e77b55fdda81d8b1662c7a2c66f733663ebd2131a95690ec210a5f782a575` |

## 4. `derive_mac_key(b_key, session_id, nonce, eph_salt, msg_seq)`

Domain: `IDRE/MACKEY/v1`

| b_key | session_id | nonce | eph_salt | msg_seq | Expected |
|:---|:---|:---|:---|:---|:---|
| `00*32` | `test-session` | 12345 | 999 | 1 | `cafe1956498a2674d894d2cf06b58af8d5121a02e2de748ff583adf93497a035` |

## 5. `update_chain_hash(chain_hash, seq, ct_hash, tag, header_hash)`

Domain: `IDRE/CHAIN/v1`

| chain_hash | seq | ct_hash | tag | header_hash | Expected |
|:---|:---|:---|:---|:---|:---|
| `00*32` | 1 | `01*32` | `02*32` | `03*32` | `fac38613531e2a2796cfbddcc316840a05939d13a034588b4d0eb1a6852c2dd7` |

---

## 6. Encoding Primitives

```
encode_u64(12345) = 0000000000003039
encode_u32(999)   = 000003e7
encode_bytes(b"hello") = 00000005 68656c6c6f
```

## 7. Verification Script

```bash
python -m pytest tests/test_phase2_hardening.py -v
```

Expected: 11 tests pass (packbits, KDF, domain separation, msg_seq, replay, tamper).
