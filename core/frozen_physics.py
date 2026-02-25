from __future__ import annotations

from typing import List, Tuple

import numpy as np

from .physics_v12 import derive_locked_plane, scan_fingerprint_bits, seeded_unit_vector


def derive_locked_planes_v12(dims: int, n_planes: int) -> List[Tuple[np.ndarray, np.ndarray]]:
    n_planes = int(n_planes)
    if n_planes < 1:
        raise ValueError("n_planes must be >= 1")
    out: List[Tuple[np.ndarray, np.ndarray]] = []
    for i in range(n_planes):
        out.append(derive_locked_plane(int(dims), domain=b"MTI/HIVE/V12/PLANE/" + i.to_bytes(2, "big")))
    return out


def compute_fingerprint_bits_frozen_v12(
    *,
    seed: int,
    embedding_dim: int = 64,
    planes: int = 4,
    n_angles: int = 72,
    threshold_p: int = 1,
    threshold_q: int = 2,
    anchor_weight: float = 80.0,
    network_id: bytes = b"IDRE-DEFAULT",
) -> List[int]:
    """
    Deterministic fingerprint bits for the frozen backend.

    Fix 4: threshold now rational (threshold_p / threshold_q).
    Fix 5: removed dead params (tau_frac, scan_resolution).
    Fix 3: network_id for deployment-bound probes.
    """
    seed = int(seed)
    embedding_dim = int(embedding_dim)
    ww = seeded_unit_vector(seed, embedding_dim, domain=b"MTI/HIVE/V12/ANCHOR").astype(np.float64) * float(anchor_weight)
    bias = 0.0

    bits: List[int] = []
    for plane_idx, (u, w) in enumerate(derive_locked_planes_v12(embedding_dim, planes)):
        bits.extend(
            scan_fingerprint_bits(
                weights=ww,
                bias=bias,
                u=u,
                w=w,
                n_angles=int(n_angles),
                threshold_p=int(threshold_p),
                threshold_q=int(threshold_q),
                network_id=bytes(network_id),
            )
        )
    return bits

