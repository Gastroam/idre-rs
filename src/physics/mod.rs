use crate::crypto::hash::{expand_bytes, sha256};

/// Deterministic integer plane basis (u, w). Pure Integer Geometry.
pub fn derive_locked_plane(dims: usize, domain: &[u8]) -> (Vec<i64>, Vec<i64>) {
    if dims < 1 {
        panic!("dims must be >= 1");
    }
    if dims == 1 {
        return (vec![1], vec![1]);
    }

    let mut payload = Vec::new();
    payload.extend_from_slice(domain);
    payload.extend_from_slice(&(dims as u32).to_be_bytes());

    let seed = sha256(&payload);
    let u_bytes = expand_bytes(&seed, dims * 2, b"U/");
    let w_bytes = expand_bytes(&seed, dims * 2, b"W/");

    let mut u = Vec::with_capacity(dims);
    let mut w = Vec::with_capacity(dims);

    for i in 0..dims {
        let u_val = u16::from_be_bytes([u_bytes[i * 2], u_bytes[i * 2 + 1]]);
        let w_val = u16::from_be_bytes([w_bytes[i * 2], w_bytes[i * 2 + 1]]);

        let u_mapped = ((u_val as i32 % 255) - 127) as i64;
        let w_mapped = ((w_val as i32 % 255) - 127) as i64;

        u.push(u_mapped);
        w.push(w_mapped);
    }

    (u, w)
}

pub fn derive_locked_planes(dims: usize, n_planes: usize) -> Vec<(Vec<i64>, Vec<i64>)> {
    if n_planes < 1 {
        panic!("n_planes must be >= 1");
    }
    let mut planes = Vec::with_capacity(n_planes);
    for i in 0..n_planes {
        let mut domain = Vec::new();
        domain.extend_from_slice(b"MTI/HIVE/V12/PLANE/");
        domain.extend_from_slice(&(i as u16).to_be_bytes());
        planes.push(derive_locked_plane(dims, &domain));
    }
    planes
}

pub fn seeded_unit_vector(seed_int: u64, dims: usize, domain: &[u8]) -> Vec<i64> {
    if dims < 1 {
        panic!("dims must be >= 1");
    }

    let mut payload = Vec::new();
    payload.extend_from_slice(domain);
    payload.extend_from_slice(&seed_int.to_be_bytes());
    payload.extend_from_slice(&(dims as u32).to_be_bytes());

    let seed = sha256(&payload);
    let v_bytes = expand_bytes(&seed, dims * 2, b"V/");

    let mut v = Vec::with_capacity(dims);
    let mut sum_abs = 0;

    for i in 0..dims {
        let val = u16::from_be_bytes([v_bytes[i * 2], v_bytes[i * 2 + 1]]);
        let mapped = ((val as i32 % 255) - 127) as i64;
        v.push(mapped);
        sum_abs += mapped.abs();
    }

    if sum_abs == 0 {
        v[0] = 1;
    }

    v
}

fn dot_product(a: &[i64], b: &[i64]) -> i64 {
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}

/// Field fingerprint scan using discrete integer probes on the basis plane.
pub fn scan_fingerprint_bits(
    weights: &[i64],
    bias: i64,
    // tau is scaled internally by threshold or we pass threshold float directly
    // since we use pure int, we pass the max multiplier
    threshold_multi: f64,
    u: &[i64],
    w: &[i64],
    n_angles: usize,
    unfolding_matrix: Option<&Vec<Vec<i64>>>,
) -> Vec<u8> {
    // Default angles = 72
    let actual_angles = if n_angles == 0 { 72 } else { n_angles };

    let mut uu = u.to_vec();
    let mut ww2 = w.to_vec();

    if let Some(matrix) = unfolding_matrix {
        let dims = matrix.len();
        let mut new_u = vec![0i64; dims];
        let mut new_w = vec![0i64; dims];
        for i in 0..dims {
            for j in 0..dims {
                new_u[i] += uu[j] * matrix[j][i];
                new_w[i] += ww2[j] * matrix[j][i];
            }
        }
        uu = new_u;
        ww2 = new_w;
    }

    let x = dot_product(&uu, weights);
    let y = dot_product(&ww2, weights);

    let mut resps = Vec::with_capacity(actual_angles);
    let mut max_resp = std::i64::MIN;

    for i in 0..actual_angles {
        let probe = format!("PROBE/{}", i);
        let h = sha256(probe.as_bytes());

        let a_val = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
        let b_val = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);

        let mut a = (a_val as i32 % 21) - 10;
        let b = (b_val as i32 % 21) - 10;

        if a == 0 && b == 0 {
            a = 1;
        }

        let resp = (a as i64) * x + (b as i64) * y + bias;
        resps.push(resp);
        if resp > max_resp {
            max_resp = resp;
        }
    }

    if max_resp <= 0 {
        return vec![0; actual_angles];
    }

    let threshold_val = (max_resp as f64 * threshold_multi) as i64;

    let mut bits = Vec::with_capacity(actual_angles);
    for r in resps {
        if r > threshold_val {
            bits.push(1);
        } else {
            bits.push(0);
        }
    }

    bits
}
