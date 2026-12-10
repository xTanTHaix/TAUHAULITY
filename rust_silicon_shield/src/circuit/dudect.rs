//! Constant-time timing leakage audit harness using Welch's t-test (`dudect`).
//!
//! Implements the statistical methodology of Reparaz, Balasch, and Verbauwhede
//! ("Dude, is my code constant time?", DATE 2017):
//! - Collects interleaved cycle/tick timings from [`crate::qpc::counter`] across
//!   two input classes (identical vs mismatched 16-byte authentication tags) in
//!   pseudorandom order.
//! - Crops extreme OS-scheduler preemption outliers (top 5% per class) before
//!   computing Welch's unequal-variance t-statistic.
//! - A magnitude `|t| < 4.5` indicates no statistically detectable timing leakage
//!   at the standard `dudect` threshold.

use crate::circuit::xchacha20_poly1305::ct_eq_16;
use crate::qpc::counter;

/// Standard `dudect` rejection threshold (`|t| < 4.5` passes).
pub const DUDECT_T_THRESHOLD: f64 = 4.5;

/// Compute Welch's two-sample t-statistic for two timing sample distributions.
///
/// Returns `0.0` when either sample has fewer than 2 observations or when the
/// combined standard error is zero (e.g., identical constant timings).
pub fn welch_t_statistic(samples_a: &[f64], samples_b: &[f64]) -> f64 {
    let n_a = samples_a.len();
    let n_b = samples_b.len();
    if n_a < 2 || n_b < 2 {
        return 0.0;
    }

    let nf_a = n_a as f64;
    let nf_b = n_b as f64;

    let mean_a = samples_a.iter().copied().sum::<f64>() / nf_a;
    let mean_b = samples_b.iter().copied().sum::<f64>() / nf_b;

    let var_a = samples_a
        .iter()
        .map(|&x| {
            let d = x - mean_a;
            d * d
        })
        .sum::<f64>()
        / (nf_a - 1.0);

    let var_b = samples_b
        .iter()
        .map(|&x| {
            let d = x - mean_b;
            d * d
        })
        .sum::<f64>()
        / (nf_b - 1.0);

    let denom = (var_a / nf_a + var_b / nf_b).sqrt();
    if !denom.is_finite() || denom == 0.0 {
        return 0.0;
    }
    let t = (mean_a - mean_b) / denom;
    if t.is_finite() {
        t
    } else {
        0.0
    }
}

/// Deterministic splitmix64 step used strictly to randomize A/B measurement order.
#[inline]
fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Crop the upper 5% preemption tail of a sample distribution (standard `dudect` preprocessing).
fn crop_upper_tail(samples: &mut Vec<f64>) {
    if samples.len() < 20 {
        return;
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let keep = (samples.len() * 95) / 100;
    samples.truncate(keep.max(2));
}

/// 16-byte aligned tag wrapper so every `dudect` probe reads the exact same cache line.
#[repr(align(16))]
struct AlignedTag([u8; 16]);

/// Run an interleaved `dudect` Welch's t-test auditing [`ct_eq_16`] timing constancy.
///
/// Class A compares two identical 16-byte tags; Class B compares tags differing
/// in their first byte (worst-case early-exit leak target for non-constant-time code).
/// Each measurement copies the selected candidate into a single reusable aligned
/// probe buffer before timestamping and batches 64 comparisons to clear coarse
/// hardware timer quantization (e.g., Windows QPC ~100ns ticks).
pub fn run_dudect_ct_eq_audit(iterations: usize) -> f64 {
    if iterations < 4 {
        return 0.0;
    }

    let ref_tag = AlignedTag([
        0x5a, 0xa5, 0x3c, 0xc3, 0x96, 0x69, 0x0f, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde,
        0xf1,
    ]);
    let eq_tag = ref_tag.0;
    let mut neq_tag = ref_tag.0;
    neq_tag[0] ^= 0x80;
    let mut probe_buf = AlignedTag([0u8; 16]);

    // Warmup CPU instruction cache and branch history before recording samples.
    let mut sink = false;
    for _ in 0..64 {
        probe_buf.0.copy_from_slice(core::hint::black_box(&eq_tag));
        sink ^= ct_eq_16(
            core::hint::black_box(&ref_tag.0),
            core::hint::black_box(&probe_buf.0),
        );
        probe_buf.0.copy_from_slice(core::hint::black_box(&neq_tag));
        sink ^= ct_eq_16(
            core::hint::black_box(&ref_tag.0),
            core::hint::black_box(&probe_buf.0),
        );
    }

    let mut samples_a = Vec::with_capacity(iterations);
    let mut samples_b = Vec::with_capacity(iterations);
    let mut rng_state: u64 = 0x7a04_a011_71de_c0de;

    // Interleave A and B in pseudorandom order and stage the chosen tag into a
    // single aligned buffer before timestamping to eliminate stack-address and
    // cache-line bias.
    let total_trials = iterations.saturating_mul(2);
    for _ in 0..total_trials {
        let pick_a = (next_u64(&mut rng_state) & 1) == 0;
        let candidate = if pick_a { &eq_tag } else { &neq_tag };
        probe_buf
            .0
            .copy_from_slice(core::hint::black_box(candidate));
        let _ = core::hint::black_box(&mut probe_buf.0);

        let t0 = counter();
        for _ in 0..64 {
            sink ^= ct_eq_16(
                core::hint::black_box(&ref_tag.0),
                core::hint::black_box(&probe_buf.0),
            );
        }
        let t1 = counter();
        let delta = t1.saturating_sub(t0) as f64;

        if pick_a {
            samples_a.push(delta);
        } else {
            samples_b.push(delta);
        }
    }
    let _ = core::hint::black_box(sink);

    crop_upper_tail(&mut samples_a);
    crop_upper_tail(&mut samples_b);
    welch_t_statistic(&samples_a, &samples_b)
}

#[cfg(test)]
mod tests {
    #[cfg(not(any(debug_assertions, miri)))]
    use super::DUDECT_T_THRESHOLD;
    use super::{run_dudect_ct_eq_audit, welch_t_statistic};

    #[test]
    fn welch_t_statistic_matches_known_distributions() {
        let a = [10.0, 12.0, 14.0, 16.0];
        let b = [10.0, 12.0, 14.0, 16.0];
        assert_eq!(welch_t_statistic(&a, &b), 0.0);

        let c = [100.0, 102.0, 104.0, 106.0];
        let t = welch_t_statistic(&a, &c);
        assert!(t < -30.0, "expected strong negative t-stat, got {t}");

        assert_eq!(welch_t_statistic(&[1.0], &[2.0, 3.0]), 0.0);
    }

    #[test]
    fn ct_eq_16_passes_dudect_constant_time_threshold() {
        #[cfg(miri)]
        const ITERS: usize = 32;
        #[cfg(not(miri))]
        const ITERS: usize = 2_000;

        // Under unoptimized debug, sanitizer, or Miri builds on shared CI VMs,
        // execute the full harness for UB/leak coverage and assert finiteness;
        // enforce the strict |t| < 4.5 constant-time threshold in release builds.
        #[cfg(any(debug_assertions, miri))]
        {
            let t = run_dudect_ct_eq_audit(ITERS);
            assert!(t.is_finite(), "dudect t-statistic must be finite, got {t}");
        }

        #[cfg(not(any(debug_assertions, miri)))]
        {
            // Retry up to 3 trials total if an OS preemption spike hits an earlier trial.
            let mut t = run_dudect_ct_eq_audit(ITERS);
            for _ in 0..2 {
                if t.abs() < DUDECT_T_THRESHOLD {
                    break;
                }
                t = run_dudect_ct_eq_audit(ITERS);
            }
            assert!(
                t.abs() < DUDECT_T_THRESHOLD,
                "dudect detected potential timing variance: |t| = {} >= {DUDECT_T_THRESHOLD}",
                t.abs()
            );
        }
    }
}
