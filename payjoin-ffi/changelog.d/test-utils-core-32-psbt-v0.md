### Bug Fixes

- The test utilities enabled by the `_test-utils` feature work with Bitcoin
  Core 32. Core 32 returns a version 2 PSBT from `walletcreatefundedpsbt`
  by default, which payjoin can't parse, so `SenderBuilder` rejected it
  with `PsbtParseError.InvalidPsbt`. `RpcClient.call` now asks Core 32 and
  later for a version 0 PSBT when it calls `walletcreatefundedpsbt`,
  unless the caller passed a `psbt_version` argument. Calls to older nodes,
  such as the Core 29 that the test utilities download when `BITCOIND_EXE`
  is unset, are sent unchanged.
