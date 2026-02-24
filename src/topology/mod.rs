use crate::crypto::hash::expand_bytes;

pub fn deterministic_shuffle_and_signs(dim: usize, seed: u64) -> (Vec<usize>, Vec<i64>) {
    let s_bytes = seed.to_be_bytes();
    let stream = expand_bytes(&s_bytes, dim * 4, b"TOPOLOGY/FOLD/");

    let mut perm: Vec<usize> = (0..dim).collect();
    let mut signs: Vec<i64> = vec![1; dim];

    // Fisher-Yates with SHA256 entropy
    for i in (1..dim).rev() {
        let idx = i * 4;
        let rand_val = u32::from_be_bytes([
            stream[idx],
            stream[idx + 1],
            stream[idx + 2],
            stream[idx + 3],
        ]) as usize;
        let j = rand_val % (i + 1);
        perm.swap(i, j);
    }

    let stream_signs = expand_bytes(&s_bytes, dim, b"TOPOLOGY/SIGNS/");
    for i in 0..dim {
        if stream_signs[i] % 2 == 0 {
            signs[i] = -1;
        }
    }

    (perm, signs)
}

/// Generate a deterministic random orthonormal matrix (Signed Permutation).
/// Used as the Folding Matrix P_fold. Pure Integer Geometry.
pub fn generate_orthonormal_matrix(dim: usize, seed: u64) -> Vec<Vec<i64>> {
    if dim < 1 {
        panic!("dim must be >= 1");
    }
    let (perm, signs) = deterministic_shuffle_and_signs(dim, seed);
    let mut p = vec![vec![0i64; dim]; dim];
    for i in 0..dim {
        p[i][perm[i]] = signs[i];
    }
    p
}

/// Apply Folding: v_fold = v_true @ P_fold
pub fn fold_vector(v: &[i64], p_fold: &[Vec<i64>]) -> Vec<i64> {
    let dim = v.len();
    let mut out = vec![0i64; dim];
    for i in 0..dim {
        for j in 0..dim {
            out[i] += v[j] * p_fold[j][i];
        }
    }
    out
}

pub fn unfold_basis(u: &[i64], w: &[i64], p_fold: &[Vec<i64>]) -> (Vec<i64>, Vec<i64>) {
    let u_prime = fold_vector(u, p_fold);
    let w_prime = fold_vector(w, p_fold);
    (u_prime, w_prime)
}

/// Manages the 'Ghost Topology' (Vector Space Folding).
pub struct TopologyManager {
    pub seed: u64,
    pub dim: usize,
    p_fold: Vec<Vec<i64>>,
    p_unfold: Vec<Vec<i64>>,
}

impl TopologyManager {
    pub fn new(seed: u64, dim: usize) -> Self {
        let p_fold = generate_orthonormal_matrix(dim, seed);
        // Unfolding requires rotating the Probe Plane by P_fold to match the Folded Space
        // So P_unfold is the SAME as P_fold (Rotation Matrix)
        let p_unfold = p_fold.clone();

        Self {
            seed,
            dim,
            p_fold,
            p_unfold,
        }
    }

    pub fn folding_matrix(&self) -> &Vec<Vec<i64>> {
        &self.p_fold
    }

    pub fn unfolding_matrix(&self) -> &Vec<Vec<i64>> {
        &self.p_unfold
    }

    pub fn fold_substrate(&self, weights: &[i64]) -> Vec<i64> {
        fold_vector(weights, &self.p_fold)
    }
}
