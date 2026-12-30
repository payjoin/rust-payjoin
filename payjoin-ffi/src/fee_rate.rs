//! Fee rate type shared by the send and receive bindings.

use crate::error::FfiValidationError;
use crate::validation::validate_fee_rate_sat_per_kwu;

/// A fee rate in satoshis per 1000 weight units (sat/kwu).
///
/// 1 sat/vB is 250 sat/kwu. Build one with [`fee_rate_from_sat_per_kwu`],
/// [`fee_rate_from_sat_per_vb_ceil`] or [`fee_rate_from_sat_per_vb_floor`] so the unit
/// is named where the number is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FeeRate {
    pub sat_per_kwu: u64,
}

impl FeeRate {
    pub(crate) fn into_core(self) -> Result<payjoin::bitcoin::FeeRate, FfiValidationError> {
        validate_fee_rate_sat_per_kwu(self.sat_per_kwu)
    }
}

/// Build a [`FeeRate`] from satoshis per 1000 weight units.
#[uniffi::export]
pub fn fee_rate_from_sat_per_kwu(sat_per_kwu: u64) -> Result<FeeRate, FfiValidationError> {
    let rate = FeeRate { sat_per_kwu };
    rate.into_core()?;
    Ok(rate)
}

/// Build a [`FeeRate`] from satoshis per virtual byte, rounding up to a whole sat/kwu.
///
/// Use this for a minimum, so that rounding never weakens it. Steps are 0.004 sat/vB:
/// 0.1 sat/vB is exactly 25 sat/kwu, and 0.101 sat/vB rounds up to 26 sat/kwu.
#[uniffi::export]
pub fn fee_rate_from_sat_per_vb_ceil(sat_per_vb: f64) -> Result<FeeRate, FfiValidationError> {
    let nearest = nearest_sat_per_kwu(sat_per_vb)?;
    let too_low = nearest as f64 / SAT_PER_KWU_IN_SAT_PER_VB < sat_per_vb;
    checked_from_sat_per_vb(sat_per_vb, nearest.saturating_add(too_low.into()))
}

/// Build a [`FeeRate`] from satoshis per virtual byte, rounding down to a whole sat/kwu.
///
/// Use this for a maximum, so that rounding never exceeds it. Steps are 0.004 sat/vB:
/// 0.1 sat/vB is exactly 25 sat/kwu, and 0.103 sat/vB rounds down to 25 sat/kwu.
#[uniffi::export]
pub fn fee_rate_from_sat_per_vb_floor(sat_per_vb: f64) -> Result<FeeRate, FfiValidationError> {
    let nearest = nearest_sat_per_kwu(sat_per_vb)?;
    let too_high = nearest as f64 / SAT_PER_KWU_IN_SAT_PER_VB > sat_per_vb;
    checked_from_sat_per_vb(sat_per_vb, nearest.saturating_sub(too_high.into()))
}

/// Number of sat/kwu in 1 sat/vB.
const SAT_PER_KWU_IN_SAT_PER_VB: f64 = 250.0;

/// The whole sat/kwu closest to `sat_per_vb`, for the caller to adjust in its direction.
///
/// Rounding the product itself up or down can be wrong for exact rates: 4.004 * 250.0
/// is slightly less than 1001. Values too large for a `u64` saturate and are rejected by
/// [`checked_from_sat_per_vb`].
fn nearest_sat_per_kwu(sat_per_vb: f64) -> Result<u64, FfiValidationError> {
    if !sat_per_vb.is_finite() || sat_per_vb < 0.0 {
        return Err(FfiValidationError::FeeRateInvalid { sat_per_vb });
    }
    Ok((sat_per_vb * SAT_PER_KWU_IN_SAT_PER_VB).round() as u64)
}

fn checked_from_sat_per_vb(
    sat_per_vb: f64,
    sat_per_kwu: u64,
) -> Result<FeeRate, FfiValidationError> {
    fee_rate_from_sat_per_kwu(sat_per_kwu)
        .map_err(|_| FfiValidationError::FeeRateInvalid { sat_per_vb })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_sat_per_vb_is_not_rounded() {
        for (sat_per_vb, sat_per_kwu) in [
            (0.0, 0),
            (0.1, 25),
            (0.004, 1),
            (4.004, 1_001),
            (1.0, 250),
            (1.1, 275),
            (2.5, 625),
            (250.0, 62_500),
        ] {
            let expected = FeeRate { sat_per_kwu };
            assert_eq!(fee_rate_from_sat_per_vb_ceil(sat_per_vb).unwrap(), expected);
            assert_eq!(fee_rate_from_sat_per_vb_floor(sat_per_vb).unwrap(), expected);
        }
        for sat_per_kwu in 0..=250_000 {
            let sat_per_vb = sat_per_kwu as f64 / 250.0;
            let expected = FeeRate { sat_per_kwu };
            assert_eq!(fee_rate_from_sat_per_vb_ceil(sat_per_vb).unwrap(), expected);
            assert_eq!(fee_rate_from_sat_per_vb_floor(sat_per_vb).unwrap(), expected);
        }
    }

    #[test]
    fn inexact_sat_per_vb_rounds_in_the_named_direction() {
        for (sat_per_vb, floor, ceil) in [
            (0.001, 0, 1),
            (0.101, 25, 26),
            (0.102, 25, 26),
            (0.103, 25, 26),
            // Floating-point addition lands just above 0.3.
            (0.1 + 0.2, 75, 76),
        ] {
            let floor = FeeRate { sat_per_kwu: floor };
            let ceil = FeeRate { sat_per_kwu: ceil };
            assert_eq!(fee_rate_from_sat_per_vb_floor(sat_per_vb).unwrap(), floor);
            assert_eq!(fee_rate_from_sat_per_vb_ceil(sat_per_vb).unwrap(), ceil);
        }
    }

    #[test]
    fn sat_per_vb_rejects_values_that_are_not_fee_rates() {
        for sat_per_vb in [-1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1e300, 2e10] {
            for result in [
                fee_rate_from_sat_per_vb_ceil(sat_per_vb),
                fee_rate_from_sat_per_vb_floor(sat_per_vb),
            ] {
                assert!(matches!(result, Err(FfiValidationError::FeeRateInvalid { .. })));
            }
        }
    }

    #[test]
    fn rates_are_bounded_by_a_full_block() {
        let max = u64::MAX / 4_000_000;
        let max_rate = fee_rate_from_sat_per_kwu(max).unwrap();
        let max_sat_per_vb = max as f64 / 250.0;
        assert_eq!(fee_rate_from_sat_per_vb_ceil(max_sat_per_vb).unwrap(), max_rate);
        assert_eq!(fee_rate_from_sat_per_vb_floor(max_sat_per_vb).unwrap(), max_rate);

        // Between the largest rate and the next step, only rounding down is in range.
        let above_max = (max as f64 + 0.5) / 250.0;
        assert!(fee_rate_from_sat_per_vb_ceil(above_max).is_err());
        assert_eq!(fee_rate_from_sat_per_vb_floor(above_max).unwrap(), max_rate);

        let next_step = (max + 1) as f64 / 250.0;
        assert!(fee_rate_from_sat_per_vb_ceil(next_step).is_err());
        assert!(fee_rate_from_sat_per_vb_floor(next_step).is_err());
        assert!(fee_rate_from_sat_per_kwu(max + 1).is_err());
        assert!(FeeRate { sat_per_kwu: u64::MAX }.into_core().is_err());
    }

    #[test]
    fn matches_core_broadcast_minimum() {
        let core = payjoin::bitcoin::FeeRate::BROADCAST_MIN;
        assert_eq!(fee_rate_from_sat_per_vb_ceil(1.0).unwrap().into_core().unwrap(), core);
    }
}
