- **Breaking:** Sender builders and receiver methods now take a `FeeRate`
  record. Wrap existing sender and broadcast check rates with
  `fee_rate_from_sat_per_kwu`. For `apply_fee_range` and `with_max_fee_rate`,
  use `fee_rate_from_sat_per_vb_ceil` for a minimum and
  `fee_rate_from_sat_per_vb_floor` for a cap. Both accept fractional rates
  and round to a step of 0.004 sat/vB in the direction they name. Optional
  rates can still be omitted. Fee contributions remain in satoshis.
- `with_max_fee_rate` now raises `FfiValidationError` instead of `FeeRateError`
  and checks that the rate can be multiplied by a full block's weight.
