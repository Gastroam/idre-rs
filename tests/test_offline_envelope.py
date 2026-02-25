from __future__ import annotations

import hashlib
import hmac

from core.frozen_physics import compute_fingerprint_bits_frozen_v12
from core.physics_v12 import packbits
from core.offline_envelope import open_envelope, seal
from core.profile import compute_field_profile_id
from core.vocab_codec import decode_text as vocab_decode_text, encode_text as vocab_encode_text, load_vocab

PEPPER = "test_offline_pepper"

def _default_profile() -> dict:
    return {
        "proto": "HIVE-P2P/1.3",
        "backend": "frozen",
        "freeze_field": True,
        "embedding_dim": 64,
        "planes": 4,
        "tau_p": 11,
        "tau_q": 20,
        "n_angles": 72,
        "threshold_p": 1,
        "threshold_q": 2,
        "anchor_weight": 80.0,
        "network_id": b"IDRE-DEFAULT".hex(),
    }

def _derive_b_key(bits):
    """Derive B_key from bits + pepper."""
    return hmac.new(PEPPER.encode("utf-8"), packbits(bits), hashlib.sha256).digest()

def test_offline_envelope_roundtrip_and_tamper() -> None:
    seed = 7245
    bits = compute_fingerprint_bits_frozen_v12(seed=seed)
    b_key = _derive_b_key(bits)
    profile_id = compute_field_profile_id(_default_profile())

    pt = (b"hello offline sealed letter: " * 32)[:1024]
    blob = seal(b_key=b_key, plaintext=pt, field_profile_id=profile_id, expires_in_ms=60_000, compressed=False)

    ok, reason, hdr, out = open_envelope(b_key=b_key, blob=blob, expected_field_profile_id=profile_id)
    assert ok, reason
    assert hdr is not None
    assert out == pt

    tam = bytearray(blob)
    tam[-1] ^= 0x01
    ok2, reason2, _, _ = open_envelope(b_key=b_key, blob=bytes(tam), expected_field_profile_id=profile_id)
    assert not ok2
    assert reason2 in ("corrupt", "bad_payload_len", "bad_header_len")

def test_offline_envelope_expired() -> None:
    seed = 7245
    bits = compute_fingerprint_bits_frozen_v12(seed=seed)
    b_key = _derive_b_key(bits)
    profile_id = compute_field_profile_id(_default_profile())

    created = 1_700_000_000_000
    blob = seal(
        b_key=b_key,
        plaintext=b"x",
        field_profile_id=profile_id,
        created_at_ms=created,
        expires_in_ms=1000,
        compressed=False,
    )

    ok, reason, _, _ = open_envelope(
        b_key=b_key,
        blob=blob,
        expected_field_profile_id=profile_id,
        now_ms=created + 5000,
        enforce_time=True,
    )
    assert not ok
    assert reason == "expired"

def test_offline_envelope_with_vocab_codec_roundtrip(tmp_path) -> None:
    seed = 7245
    bits = compute_fingerprint_bits_frozen_v12(seed=seed)
    b_key = _derive_b_key(bits)
    profile_id = compute_field_profile_id(_default_profile())

    tokens = ["Hello", " ", "world", "!", "\n"]
    vocab_path = tmp_path / "vocab.json"
    vocab_path.write_text(__import__("json").dumps(tokens), encoding="utf-8")
    vocab = load_vocab(str(vocab_path))

    s = "Hello world!\nHello world!"
    pt = vocab_encode_text(s, vocab, allow_literals=True)
    blob = seal(b_key=b_key, plaintext=pt, field_profile_id=profile_id, expires_in_ms=60_000, compressed=False)

    ok, reason, _hdr, out = open_envelope(b_key=b_key, blob=blob, expected_field_profile_id=profile_id)
    assert ok, reason
    assert out is not None
    ok2, reason2, text = vocab_decode_text(out, vocab, allow_literals=True)
    assert ok2, reason2
    assert text == s
