# IDRE Threat Model (v2.5)

This repo is a **research prototype**. This document prevents accidental overclaims.

## Scope

IDRE targets **sovereign, pre-provisioned networks** — military enclaves, embassy links, air-gapped meshes — where third-party trust (PKI, CAs) is unacceptable. It is **not** a replacement for TLS, Signal, or WireGuard on the public internet.

## Assets We Protect

- **Payload confidentiality**: only peers with the same Field Provisioning Bundle can decrypt.
- **Integrity**: message/header tampering is detected (MAC over AAD + ciphertext).
- **Replay resistance**: captured packets are not accepted again (nonce window + chain hash + strict-linear `msg_seq` enforcement).
- **Metadata confidentiality** (optional): encrypted headers and rotating route tags hide `src/dst/session_id` from observers.
- **Service stealth** (optional): Dark Mode Gatekeeper makes ports appear closed to scanners.

## Adversary Capabilities

- Full network observer (can record all traffic).
- Active MITM: can drop, delay, replay, reorder, and mutate packets/headers.
- Can run their own nodes with arbitrary seeds/configs.
- Can attempt resource exhaustion (oversize bodies/payloads, rapid requests).
- Algorithm knowledge: knows the full IDRE specification and source code.
- Model access: possesses base model weights (not the private Field Provisioning Bundle).

## Security Assumptions

- **The Field Provisioning Bundle is secret.**
  - Comprises: seed, topology seed, pepper, vocabulary, network_id. All must remain confidential.
  - If an attacker learns the full bundle, confidentiality is lost (symmetric-key reality).
  - Partial compromise (any single component) yields noise, not plaintext (see §4.1 of the paper).
- **Clocks are "trusted enough"** when using timestamp enforcement.
- **Provisioning channel is secure.** The security of out-of-band provisioning is outside IDRE's scope.

## What Protects What

| Layer | Mechanism | Protection |
|:---|:---|:---|
| Key Derivation | `b_key = HMAC-SHA256(pepper, packbits(bits))` | Root key binding — raw bits never used directly |
| Canonical KDF | `kdf(domain, *parts)` with length-prefixed encoding | Ambiguous-concat resistance across all derivations |
| Salt Derivation | `kdf("IDRE/SALT/v1", b_key, session_id, nonce, eph_salt, msg_seq, block_idx)` | Full input binding — every parameter affects keystream |
| MAC Key | `kdf("IDRE/MACKEY/v1", b_key, session_id, nonce, eph_salt, msg_seq)` | Per-packet authentication with seq binding |
| Handshake (`VERIFY_REQ`) | One-time challenge + field proof | Same-field authentication, session fixation prevention |
| Data plane | HMAC-SHA256(mac_key, aad ∥ ct) | Integrity + authenticity |
| Freshness | `created_at_ms` / `expires_at_ms` in AAD | Stale packet rejection |
| `msg_seq` on Wire | Carried in authenticated header (AAD) | Eliminates trial-and-error; strict-linear gap policy |
| Anti-replay | Per-session nonce window (checked after auth) + `msg_seq` monotonic enforcement | Replay/reorder rejection |
| Anti-rollback | Transcript commitment: `kdf("IDRE/CHAIN/v1", H_t, seq, ct_hash, tag, header_hash)` | Content-bound chain — requires full history to reconstruct |
| Domain Binding | `network_id` in probe coefficient derivation | Prevents cross-deployment precomputation |
| Weight Hiding | `b_key = HMAC(pepper, packbits(bits))` | Gradient-descent resistance |
| Encrypted Headers | XOR stream cipher on header dict | Metadata confidentiality |
| Route Tags | `SHA256("ROUTE/" ∥ b_key ∥ epoch)[:16]` | Unlinkable cross-epoch routing |
| Dark Mode Gatekeeper | SPA knock + per-IP rate limiting | Service stealth + DoS mitigation |
| Ouroboros Ratchet | Consensus-triggered key rotation | Forward secrecy (per epoch) |
| Ghost Topology | Orthonormal fold matrix | Independent geometric obfuscation |
| Neural Codec | Session-bound Hebbian compression | Traffic shape obfuscation |
| Deterministic Padding | `kdf("IDRE/PAD/v1", b_key, nonce, msg_seq)` | Removes timing side-channel from padding |
| Vocab binding | `vocab_id = SHA256(tokens)` | Network domain separation |

## State Machine Ordering Guarantees

- **Lattice evolution only after full pipeline success**: MAC verify → decrypt → evolve. A MAC-valid but malformed payload does NOT evolve lattice state.
- **Strict-linear transcript**: chain hash advances only on successful delivery. Gaps are handled by multiverse phantom fast-forward (window-bounded, max 5).
- **Multiverse collapse**: when a phantom timeline validates, all other timelines for that peer are pruned. Max 2 active timelines per peer.

## Multiverse Healing (Gap Recovery)

When packet loss causes sender/receiver chain hash desync:

1. Receiver detects gap: `wire_msg_seq > in_seq + 1`
2. If `healing_mode == "multiverse"`: fast-forward chain hash over gap using phantom hashes (empty transcript data for skipped packets)
3. Try decrypt with phantom hash + wire `msg_seq`
4. On success: clone session as phantom timeline
5. Phantom hashes use empty transcript data — **intentionally weaker** than sovereign chain (no ct/tag/header for skipped packets). Acceptable because:
   - Window is tight (≤5 packets)
   - Sovereign trial with full transcript is always tried first
   - Phantom timeline collapses on next successful delivery

## Excluded from Adversary Model

- **Side-channel attacks**: timing, power, electromagnetic analysis. Implementation is in Python (not constant-time). Protocol-level analysis only.
- **Quantum adversary** (post-Grover): symmetric components (HMAC-SHA256) are affected by Grover's quadratic speedup. With ≥256-bit equivalent entropy in the bundle, this remains infeasible.

## Known Hard Problems (Future Work)

- Independent cryptanalysis of the IDRE stream cipher (Permute→XOR).
- Standard-model proof (currently ROM only).
- Formal verification (Tamarin/ProVerif).
- Key provisioning UX and rotation workflows.
- Side-channel hardening for non-Python implementations (Rust port).
- Transport layer security (IDRE-Silence robustness).
- State machine formal specification (explicit lifecycle diagram).
