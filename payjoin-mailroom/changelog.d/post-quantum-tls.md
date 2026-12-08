- Use the aws-lc-rs TLS crypto provider instead of ring when no
  process-wide rustls `CryptoProvider` is installed. This covers every TLS
  client and server the mailroom builds: the OHTTP relay, the OTLP metrics
  exporter, access-control list downloads, ACME, and manual TLS. aws-lc-rs
  prefers the hybrid post-quantum X25519MLKEM768 key exchange and uses
  classical X25519 with peers that do not support it. An installed
  provider is still used, unless it supports none of rustls's safe
  default protocol versions, in which case the mailroom logs a warning
  and uses aws-lc-rs instead of panicking. Building aws-lc-rs needs a C
  compiler and, on some targets, CMake.

### API Changes

- `ohttp_relay::Service::new_with_roots` returns
  `Result<Self, rustls::Error>`, failing if no usable TLS client config
  can be built, instead of `Self`.
- `access_control::spawn_address_list_updater` is no longer public.

### API Additions

- Add `tls_server_config`, behind the `_manual-tls` feature, which builds
  the `RustlsConfig` for `serve_manual_tls` from a DER certificate chain
  and private key. It advertises HTTP/2 and HTTP/1.1 via ALPN and uses
  the same crypto provider as the rest of the mailroom.
