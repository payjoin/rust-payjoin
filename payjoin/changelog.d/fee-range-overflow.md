### Bug Fixes

- `Receiver<WantsFeeRange>::apply_fee_range` returns an error instead of
  overflowing when heavy receiver inputs at a high fee rate push the fee
  past the range of an amount. Each input weight and fee rate could be
  valid on its own while their product panicked in debug builds or
  wrapped to a tiny fee in release builds.
- Reporting a fee above the receiver's maximum fee rate no longer
  overflows while computing the proposed rate for a fee that large.
