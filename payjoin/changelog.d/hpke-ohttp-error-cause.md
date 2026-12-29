### Bug Fixes

- Stop the v2 sender's `CreateRequestError` and `DecapsulationError`, the
  sender's `ValidationError` and `ResponseError`, and the v2 receiver's
  `CreateRequestError` and `SessionError` from repeating an underlying
  error's message in their source chains. Their `Display` now describes
  only their own failure and `source()` carries the cause, so a
  chain-aware printer such as anyhow's `{:#}` reports each cause once.
  Plain `{}` no longer includes the cause. This also applies to v1
  senders: `ResponseError` for an invalid response now displays only "The
  receiver sent an invalid response" (#2093).
- `PersistedError::source()` now returns the wrapped error's source, so a
  chain-aware printer reports the cause of a failed session transition
  instead of stopping at the wrapped error's message.
