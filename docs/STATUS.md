# IDRE Clean: Goal vs Current State

This document is intentionally blunt. It is here to keep reviewers aligned on what this repo *is* and *is not*.

## Goal

- Provide a minimal, reproducible reference implementation of **IDRE/Hive v2.5** primitives + wire framing.
- Provide a black-box adversary harness for regression testing.
- Provide an optional **vocab/token codec** to deterministically compress text into token indices (no LLM dependency).

## Current State (What Works)

- **Field-bound verification handshake** (`VERIFY_REQ`): proves peers share the same field.
- **Handshake anti-replay**: one-time challenges prevent VERIFY_REQ replay / session fixation after restart.
- **Per-message integrity**: `HMAC-SHA256(mac_key, aad || ct)` with AAD binding header metadata.
- **Freshness control**: `created_at_ms` / `expires_at_ms` in authenticated AAD with policy enforcement.
- **Replay rejection**: per-session nonce window; replay checked *after* authentication. Strict-linear gap policy: `in_seq < msg_seq ≤ in_seq + window`.
- **Noise-tolerant payload framing**: bytes appended after `[ct][tag]` are ignored by design.
- **Vocab/token payloads** (optional): deterministic text encoding with vocab mismatch detection (`wrong_vocab`).
- **Offline sealed letter** (`IDRE-OFFLINE/1`): sessionless, time-bounded, MAC'd envelope.
- **Neural Payload Compression**: Session-bound learning codec (`NeuralCodec`) for bandwidth efficiency.
- **Pepper Root Key** (`b_key`): `HMAC-SHA256(pepper, packbits(bits))` is the root for all downstream crypto. Raw bits never used directly as key material.
- **Anti-Rollback**: Transcript commitment chain hash (`ct_hash + tag + header_hash`) prevents intra-session replay/forking.
- **Ghost Topology**: Deterministic vector-space folding via orthonormal rotation matrix.
- **Dark Mode Gatekeeper (SPA)**: UDP proxy with Single Packet Authorization — drops all traffic by default, validates cryptographic knocks, per-IP rate limiting before crypto.
- **Encrypted Headers + Rotating Route Tags**: Header encryption hides `src/dst/session_id` from observers; 16-byte route tags rotate every epoch for unlinkable routing.
- **Ouroboros Ratchet**: Consensus-triggered key rotation for forward secrecy tied to external finality events.
- **Canonical KDF** (`core/kdf.py`): Domain-separated, length-prefixed KDF for all derivations. Eliminates ambiguous-concat attacks.
- **Domain-Bound Probes**: Probe coefficients are bound to `network_id`, preventing precomputation attacks across deployments.
- **Rational Arithmetic**: Physics thresholds use integer `p/q` rational params — no floating-point in the security path.
- **`msg_seq` on Wire**: Sequence number carried in authenticated header, receiver extracts directly (no window trial).
- **Deterministic Padding**: Padding derived from `kdf("IDRE/PAD/v1", b_key, nonce, msg_seq)` — fully deterministic ciphertext.
- **Multiverse Healing**: Fork-recovery for packet loss via phantom timeline fast-forward (max 2 timelines, window-bounded).
- **Lattice Evolution Ordering**: `_evolve_lattice` called only after both MAC verification AND successful decryption.
- **73 passing tests** (62 core + 11 Phase 2 hardening).

## Known Limitations / Gaps

- **Not audited / not standardized crypto**: this is a research prototype until independently reviewed.
- **Key distribution is out of scope**: security depends on the secrecy of the Field Provisioning Bundle (seed/topology/pepper/vocabulary).
- **Forward secrecy**: limited to Ouroboros Ratchet (requires external consensus events). No ephemeral DH.
- **Side-channel analysis**: excluded from adversary model. Implementation is in Python (not constant-time). Protocol-level analysis only.
- **Transport layer**: IDRE-Silence (audio transport) is implemented but excluded from this release; planned for future publication.
- **Multiverse phantom hash**: Gap fast-forward uses empty transcript data (no ct/tag/header for skipped packets). Intentional — window is small (5 max) and sovereign trial has full fidelity.

## Security Hardening History

### Phase 1 (v2.4 → v2.5)
- Pepper as root key (`b_key`) for all crypto derivations
- `msg_seq` threaded through salt/MAC derivation + monotonic enforcement
- Domain-bound probes (`network_id` in probe coefficients)
- Rational arithmetic (integer `threshold_p/q`, `tau_p/q`)
- Removed dead parameters (`tau`, `scan_resolution`)
- Overflow safety (Python `int` cast for dot products)
- Transcript commitment (`ct_hash + tag + header_hash` in chain hash)

### Phase 2 (v2.5 hardening)
- Canonical KDF module (`core/kdf.py`) — domain-separated, length-prefixed
- Real `packbits` (8-bits-per-byte, MSB-first)
- Full KDF input binding (`nonce`/`eph_salt` in salt, `msg_seq` in MAC key)
- `msg_seq` on wire in authenticated header
- Deterministic padding (no `secrets.randbits`)
- Strict-linear gap policy with explicit accept/reject semantics
- Lattice evolution after decrypt (not before)
- Golden test vectors (`IDRE_TEST_VECTOR_0003.md`)
