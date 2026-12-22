//! Fee rate type shared by the send and receive bindings.

use crate::error::FfiValidationError;
use crate::validation::validate_fee_rate_sat_per_kwu;

/// A fee rate in satoshis per 1000 weight units (sat/kwu).
///
/// 1 sat/vB is 250 sat/kwu. Build one with [`fee_rate_from_sat_per_vb`] or
/// [`fee_rate_from_sat_per_kwu`] so the unit is named where the number is written.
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

/// Build a [`FeeRate`] from satoshis per virtual byte.
///
/// The supplied value must round-trip through whole sat/kwu (steps of 0.004 sat/vB).
/// For example, 0.1 sat/vB is 25 sat/kwu. For 0.101 sat/vB, the caller must decide
/// whether to round up for a minimum or down for a maximum. Floating-point arithmetic
/// such as `0.1 + 0.2` can also produce an inexact input.
#[uniffi::export]
pub fn fee_rate_from_sat_per_vb(sat_per_vb: f64) -> Result<FeeRate, FfiValidationError> {
    const VBYTES_PER_KWU: f64 = 250.0;

    let invalid = || FfiValidationError::FeeRateInvalid { sat_per_vb };
    if !sat_per_vb.is_finite() || sat_per_vb < 0.0 {
        return Err(invalid());
    }
    // Multiplication alone can introduce a fractional part, e.g. for 4.004 sat/vB.
    // Round to find a candidate, then require it to reproduce the supplied value.
    let candidate = (sat_per_vb * VBYTES_PER_KWU).round();
    if candidate >= u64::MAX as f64 {
        return Err(invalid());
    }
    let rate = fee_rate_from_sat_per_kwu(candidate as u64).map_err(|_| invalid())?;
    if rate.sat_per_kwu as f64 / VBYTES_PER_KWU != sat_per_vb {
        return Err(FfiValidationError::FeeRatePrecision { sat_per_vb });
    }
    Ok(rate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sat_per_vb_converts_to_sat_per_kwu() {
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
            assert_eq!(fee_rate_from_sat_per_vb(sat_per_vb).unwrap(), FeeRate { sat_per_kwu });
        }
    }

    #[test]
    fn inexact_rates_do_not_silently_change_a_limit() {
        for sat_per_vb in [0.001, 0.101, 0.102, 0.103, 0.1 + 0.2] {
            assert!(matches!(
                fee_rate_from_sat_per_vb(sat_per_vb),
                Err(FfiValidationError::FeeRatePrecision { .. })
            ));
        }
    }

    #[test]
    fn sat_per_vb_rejects_values_that_are_not_fee_rates() {
        for sat_per_vb in [-1.0, f64::NAN, f64::INFINITY, 1e300, 2e10] {
            assert!(matches!(
                fee_rate_from_sat_per_vb(sat_per_vb),
                Err(FfiValidationError::FeeRateInvalid { .. })
            ));
        }
    }

    #[test]
    fn sat_per_kwu_is_bounded_by_a_full_block() {
        let max = u64::MAX / 4_000_000;
        let max_rate = fee_rate_from_sat_per_kwu(max).unwrap();
        assert_eq!(fee_rate_from_sat_per_vb(max as f64 / 250.0).unwrap(), max_rate);
        assert!(fee_rate_from_sat_per_vb((max + 1) as f64 / 250.0).is_err());
        assert!(fee_rate_from_sat_per_kwu(max + 1).is_err());
        assert!(FeeRate { sat_per_kwu: u64::MAX }.into_core().is_err());
    }

    #[test]
    fn matches_core_broadcast_minimum() {
        let core = payjoin::bitcoin::FeeRate::BROADCAST_MIN;
        assert_eq!(fee_rate_from_sat_per_vb(1.0).unwrap().into_core().unwrap(), core);
    }
}
