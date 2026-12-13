//! Confidence intervals for rates over trajectories and benchmark tasks.

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Standard normal 97.5th percentile (`Phi^-1(0.975)`) for two-sided 95% intervals.
const Z_95: f64 = 1.959_963_984_540_054;

/// Default deterministic seed for task-clustered bootstrap resampling.
pub const DEFAULT_BOOTSTRAP_SEED: u64 = 0x5EED_ABC2_0261_1220;

/// Two-sided 95% Wilson score confidence interval for a binomial proportion.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WilsonCi {
    pub point: f64,
    pub lower: f64,
    pub upper: f64,
    pub k: usize,
    pub n: usize,
}

/// Compute the two-sided 95% Wilson score interval for `k` successes in `n` trials.
#[must_use]
pub fn wilson_ci_95(k: usize, n: usize) -> WilsonCi {
    if n == 0 {
        return WilsonCi {
            point: 0.0,
            lower: 0.0,
            upper: 0.0,
            k: 0,
            n: 0,
        };
    }
    let k_clamped = k.min(n);
    let nf = n as f64;
    let p = k_clamped as f64 / nf;
    let z2 = Z_95 * Z_95;
    let denom = 1.0 + z2 / nf;
    let center = (p + z2 / (2.0 * nf)) / denom;
    let rad = ((p * (1.0 - p) / nf) + z2 / (4.0 * nf * nf))
        .max(0.0)
        .sqrt();
    let margin = (Z_95 / denom) * rad;
    WilsonCi {
        point: p,
        lower: (center - margin).clamp(0.0, 1.0),
        upper: (center + margin).clamp(0.0, 1.0),
        k: k_clamped,
        n,
    }
}

/// Two-sided 95% percentile task-clustered bootstrap confidence interval.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BootstrapCi {
    pub point: f64,
    pub lower: f64,
    pub upper: f64,
    pub clusters: usize,
    pub replicates: usize,
    pub seed: u64,
}

/// Two-sided 95% percentile task-clustered paired difference bootstrap CI (`active - baseline`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PairedClusterDiffCi {
    pub point_diff: f64,
    pub lower: f64,
    pub upper: f64,
    pub clusters: usize,
    pub replicates: usize,
    pub seed: u64,
}

fn sorted_quantile(sorted: &[f64], q: f64) -> f64 {
    let finite: Vec<f64> = sorted.iter().copied().filter(|x| x.is_finite()).collect();
    if finite.is_empty() {
        return 0.0;
    }
    if finite.len() == 1 {
        return finite[0];
    }
    let pos = q.clamp(0.0, 1.0) * ((finite.len() - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    if lo == hi {
        finite[lo]
    } else {
        let frac = pos - (lo as f64);
        finite[lo] + frac * (finite[hi] - finite[lo])
    }
}

/// Deterministic task-clustered 95% percentile bootstrap CI over `(hits, total)` cells.
///
/// Empty `(0, 0)` clusters are filtered out before resampling. Returns `None` when
/// fewer than 2 non-empty clusters exist (or `replicates == 0`) rather than a
/// degenerate zero-width interval.
#[must_use]
pub fn cluster_bootstrap_ci_95(
    cluster_outcomes: &[(usize, usize)],
    replicates: usize,
    seed: u64,
) -> Option<BootstrapCi> {
    let non_empty: Vec<(usize, usize)> = cluster_outcomes
        .iter()
        .copied()
        .filter(|&(_, t)| t > 0)
        .collect();
    let clusters = non_empty.len();
    if clusters < 2 || replicates == 0 {
        return None;
    }
    let total_hits: usize = non_empty.iter().map(|&(h, t)| h.min(t)).sum();
    let total_n: usize = non_empty.iter().map(|&(_, t)| t).sum();
    let point = total_hits as f64 / total_n as f64;

    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut samples = Vec::with_capacity(replicates);
    for _ in 0..replicates {
        let mut hits = 0usize;
        let mut total = 0usize;
        for _ in 0..clusters {
            let (h, t) = non_empty[rng.gen_range(0..clusters)];
            hits += h.min(t);
            total += t;
        }
        let rate = crate::stats::rate(hits, total);
        if rate.is_finite() {
            samples.push(rate);
        }
    }
    if samples.is_empty() {
        return None;
    }
    samples.sort_by(f64::total_cmp);

    Some(BootstrapCi {
        point,
        lower: sorted_quantile(&samples, 0.025).clamp(0.0, 1.0),
        upper: sorted_quantile(&samples, 0.975).clamp(0.0, 1.0),
        clusters,
        replicates,
        seed,
    })
}

/// Deterministic task-clustered 95% percentile bootstrap CI for the paired rate
/// difference `(active - baseline)` across `(active_hits, baseline_hits, total)` cells.
#[doc(hidden)]
#[must_use]
pub fn paired_cluster_diff_bootstrap_ci_95(
    cluster_pairs: &[(usize, usize, usize)],
    replicates: usize,
    seed: u64,
) -> Option<PairedClusterDiffCi> {
    let non_empty: Vec<(usize, usize, usize)> = cluster_pairs
        .iter()
        .copied()
        .filter(|&(_, _, t)| t > 0)
        .collect();
    let clusters = non_empty.len();
    if clusters < 2 || replicates == 0 {
        return None;
    }
    let total_active: usize = non_empty.iter().map(|&(a, _, t)| a.min(t)).sum();
    let total_base: usize = non_empty.iter().map(|&(_, b, t)| b.min(t)).sum();
    let total_n: usize = non_empty.iter().map(|&(_, _, t)| t).sum();
    let point_diff = (total_active as f64 / total_n as f64) - (total_base as f64 / total_n as f64);

    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut samples = Vec::with_capacity(replicates);
    for _ in 0..replicates {
        let mut a_hits = 0usize;
        let mut b_hits = 0usize;
        let mut total = 0usize;
        for _ in 0..clusters {
            let (a, b, t) = non_empty[rng.gen_range(0..clusters)];
            a_hits += a.min(t);
            b_hits += b.min(t);
            total += t;
        }
        let diff = if total == 0 {
            0.0
        } else {
            (a_hits as f64 / total as f64) - (b_hits as f64 / total as f64)
        };
        if diff.is_finite() {
            samples.push(diff);
        }
    }
    if samples.is_empty() {
        return None;
    }
    samples.sort_by(f64::total_cmp);

    Some(PairedClusterDiffCi {
        point_diff,
        lower: sorted_quantile(&samples, 0.025).clamp(-1.0, 1.0),
        upper: sorted_quantile(&samples, 0.975).clamp(-1.0, 1.0),
        clusters,
        replicates,
        seed,
    })
}
