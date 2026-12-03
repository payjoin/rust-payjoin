### Bug Fixes

- Stop `io::Error` from repeating a wrapped error's message in its source
  chain. `Display` now describes the failure and `source()` carries the
  underlying cause, so a chain-aware printer such as anyhow's `{:#}`
  reports the cause once instead of twice (#2093).
