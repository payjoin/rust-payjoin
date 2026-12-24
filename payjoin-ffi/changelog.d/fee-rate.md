- **Breaking:** Sender builders and receiver methods now take a `FeeRate`
  record. Wrap existing sender and broadcast check rates with
  `fee_rate_from_sat_per_kwu`. For `apply_fee_range` and `with_max_fee_rate`,
  use `fee_rate_from_sat_per_vb`, which accepts fractional rates in steps of
  0.004 sat/vB and raises a precision error for inexact values. Optional
  rates can still be omitted. Fee contributions remain in satoshis.
- `with_max_fee_rate` now raises `FfiValidationError` instead of `FeeRateError`
  and checks that the rate can be multiplied by a full block's weight.
