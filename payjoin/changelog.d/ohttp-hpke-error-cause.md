### Bug Fixes

- Stop `OhttpEncapsulationError`, `InvalidBhttpResponse`, `HpkeError::Hpke`,
  and the outer v2 errors wrapping them (`DirectoryResponseError`,
  `send::v2::CreateRequestError`, `send::v2::DecapsulationError`,
  `receive::v2::CreateRequestError`, and `receive::v2::SessionError`) from
  repeating wrapped error messages in their source chains. `Display` now
  describes each layer and `source()` carries the underlying cause, so a
  chain-aware printer such as anyhow's `{:#}` reports each cause once instead
  of repeating it (#2093).
