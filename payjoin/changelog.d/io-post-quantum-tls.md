- `io` now uses aws-lc-rs instead of ring when no rustls `CryptoProvider`
  is installed, preferring the hybrid post-quantum X25519MLKEM768 key
  exchange. Building it needs a C compiler and, on some targets, CMake.

### Action Required

- `io` no longer enables reqwest's ring provider. Applications whose own
  reqwest or rustls clients relied on it should install a provider at
  startup, e.g. `rustls::crypto::aws_lc_rs::default_provider().install_default()`.
