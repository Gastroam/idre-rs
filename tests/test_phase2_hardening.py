"""Phase 2 hardening tests.

Tests cover:
- packbits correctness (8-bits-per-byte, MSB-first)
- KDF domain separation
- Ambiguous-concat resistance
- msg_seq presence in authenticated header
- Nonce reuse rejection at session level
- Header tamper → MAC failure
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import time
import unittest
from typing import Dict, Any

from core.kdf import kdf, encode_u64, encode_bytes, encode_str
from core.physics_v12 import packbits
from hive.node import FieldBoundNode
from hive.utils import canonical_json
from core.session import HiveSession
from core.vocab_codec import Vocab


def _dummy_vocab():
    tokens = ["<pad>", "<a>", "<b>"]
    return Vocab(tokens=tokens, token_to_index={t: i for i, t in enumerate(tokens)}, vocab_id=b"TEST", lens_by_first_char={})


def _make_paired_nodes(pepper="test_p2_pepper"):
    """Create two paired nodes with a forced session (shared key, fresh state)."""
    vocab = _dummy_vocab()
    a = FieldBoundNode(
        node_id="A", seed=111, anchor_seeds=(111,), anchor_weight=80.0,
        n_angles=72, threshold_p=1, threshold_q=2, planes=4, tau_p=1, tau_q=2,
        print_deliveries=False, print_events=False, freeze_field=True, backend="frozen",
        pepper=pepper, vocab=vocab,
    )
    b = FieldBoundNode(
        node_id="B", seed=222, anchor_seeds=(222,), anchor_weight=80.0,
        n_angles=72, threshold_p=1, threshold_q=2, planes=4, tau_p=1, tau_q=2,
        print_deliveries=False, print_events=False, freeze_field=True, backend="frozen",
        pepper=pepper, vocab=vocab,
    )
    sid = "test-session-p2"
    sess_a = HiveSession(session_id=sid, peer_id="B", start_time=time.time(), ratchet_key=42, ephemeral_salt=777)
    sess_b = HiveSession(session_id=sid, peer_id="A", start_time=time.time(), ratchet_key=42, ephemeral_salt=777)
    a.timelines["B"] = [sess_a]
    b.timelines["A"] = [sess_b]
    b.timelines["A"][0].codec = a.timelines["B"][0].codec
    anchor = b"genesis_p2"
    a.timelines["B"][0].chain_hash = anchor
    b.timelines["A"][0].chain_hash = anchor
    return a, b


# ---------- P2-2: packbits ----------
class TestPackbits(unittest.TestCase):
    def test_known_vector(self):
        """[1,0,1,1,0,0,0,1] -> 0xB1"""
        bits = [1, 0, 1, 1, 0, 0, 0, 1]
        result = packbits(bits)
        self.assertEqual(result, bytes([0xB1]))

    def test_partial_byte_zero_padded(self):
        """5 bits [1,1,1,0,1] -> byte with top 5 bits set: 1110_1000 = 0xE8"""
        bits = [1, 1, 1, 0, 1]
        result = packbits(bits)
        self.assertEqual(result, bytes([0xE8]))

    def test_roundtrip_deterministic(self):
        """Same input always produces same output."""
        bits = [1, 0] * 100
        self.assertEqual(packbits(bits), packbits(bits))


# ---------- P2-1: KDF domain separation ----------
class TestKDFDomainSeparation(unittest.TestCase):
    def test_different_domains_different_output(self):
        data = b"same_input"
        r1 = kdf(b"DOMAIN_A", data)
        r2 = kdf(b"DOMAIN_B", data)
        self.assertNotEqual(r1, r2)

    def test_same_domain_same_output(self):
        r1 = kdf(b"TEST", b"x", b"y")
        r2 = kdf(b"TEST", b"x", b"y")
        self.assertEqual(r1, r2)

    def test_ambiguous_concat_resistance(self):
        """kdf(d, "ab", "c") != kdf(d, "a", "bc") because of length-prefixing."""
        r1 = kdf(b"TEST", b"ab", b"c")
        r2 = kdf(b"TEST", b"a", b"bc")
        self.assertNotEqual(r1, r2, "Length-prefixing must prevent ambiguous concat")


# ---------- P2-4: msg_seq in header ----------
class TestMsgSeqInHeader(unittest.TestCase):
    def test_send_includes_msg_seq_in_header(self):
        a, b = _make_paired_nodes()
        pkt = a.send("B", "test message")
        self.assertIn("msg_seq", pkt)
        self.assertIsInstance(pkt["msg_seq"], int)
        self.assertGreater(pkt["msg_seq"], 0)

    def test_receive_uses_wire_msg_seq(self):
        """A→B send/receive round-trip uses msg_seq from wire."""
        a, b = _make_paired_nodes()
        pkt = a.send("B", "hello P2")
        res = b.receive(pkt, "A")
        self.assertEqual(res["status"], "delivered")


# ---------- Nonce reuse rejection ----------
class TestNonceReuseRejected(unittest.TestCase):
    def test_replay_same_packet_rejected(self):
        """Same packet sent twice → second delivery must be rejected."""
        a, b = _make_paired_nodes()
        pkt = a.send("B", "first message")
        res1 = b.receive(pkt, "A")
        self.assertEqual(res1["status"], "delivered")

        # Replay exact same packet
        res2 = b.receive(pkt, "A")
        self.assertNotEqual(res2["status"], "delivered")
        self.assertIn(res2["reason"], ("replay", "nonce_reuse", "mac_mismatch"))


# ---------- Header tamper → MAC failure ----------
class TestHeaderTamperRejected(unittest.TestCase):
    def test_tampered_msg_seq_rejected(self):
        """Flip msg_seq in header → MAC must fail."""
        a, b = _make_paired_nodes()
        pkt = a.send("B", "tamper test")

        # Tamper: change msg_seq
        tampered = copy.deepcopy(pkt)
        tampered["msg_seq"] = tampered.get("msg_seq", 1) + 1

        res = b.receive(tampered, "A")
        self.assertNotEqual(res["status"], "delivered",
                            "Tampered msg_seq must be rejected")

    def test_tampered_nonce_rejected(self):
        """Flip nonce in header → MAC must fail."""
        a, b = _make_paired_nodes()
        pkt = a.send("B", "nonce tamper test")

        tampered = copy.deepcopy(pkt)
        tampered["nonce"] = tampered.get("nonce", 0) ^ 1

        res = b.receive(tampered, "A")
        self.assertNotEqual(res["status"], "delivered",
                            "Tampered nonce must be rejected")


if __name__ == "__main__":
    unittest.main()
