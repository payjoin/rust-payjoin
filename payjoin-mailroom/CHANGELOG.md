# Payjoin Mailroom Changelog

## 0.2.0

### Action Required

For operators upgrading from 0.1.3:

- Check the config file and `PJ_*` variables against the settings now refused at startup, listed under Changes below: zero durations, a `telemetry.endpoint` that is not a plain http(s) URL, a blank `telemetry.auth_token` or one that is not a valid header value, an empty `acme.domains` list, blank list entries and `blocked_regions` entries that are not two-letter country codes
- Build with a C compiler available, and CMake on targets that need it, since the mailroom now builds the aws-lc-rs TLS crypto provider
- Set OTLP credentials with `telemetry.auth_token` alone. An `Authorization` header in `OTEL_EXPORTER_OTLP_HEADERS` no longer replaces it, and `OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE` is ignored
- Make sure every gateway the relay must reach has a public address. The relay now refuses gateways on loopback, private and other special-purpose addresses
- Behind a reverse proxy that connects from a public address, expect every client to share one client's limits of two gateway probes and 16 bootstrap tunnels, since clients are told apart by the connection's peer address. A proxy on a loopback or private address is limited only relay-wide
- Restrict an existing OHTTP key file, `ohttp-keys/1.ikm` in `storage_dir`, to mode `0600` if others can read it. Only new key files are created with that mode

Library users: building `config::Config` with a struct literal no longer compiles, some functions were renamed, changed or made private, and the public `bitcoin-ohttp` and `tokio-rustls-acme` dependencies moved to new major versions. API Changes lists each.

### Changes

- Reject invalid settings at startup, with an error that names the setting: a zero `timeout`, `mailbox_ttl` or `blocked_addresses_refresh_secs`, a `telemetry.endpoint` that is not an http(s) URL or has a query or fragment, a blank `telemetry.auth_token`, an empty `acme.domains` list or a blank entry in it, a blank `acme.contact` entry, and a `blocked_regions` entry that is not a two-letter country code. A `blocked_ips` entry that is blank or not an IP address or CIDR range is now refused with the others, before access control is set up, where it used to stop startup with an error that did not name the setting. `blocked_regions` now matches regardless of case, and a `telemetry.endpoint` ending in `/` no longer sends metrics to `//v1/metrics`
- Reject an `allowed_purposes` response whose entry count exceeds its length before allocating for the entries
- Check the Content-Type of a gateway's `allowed_purposes` response before reading its body, and stop reading after 8 KiB, so a probed gateway cannot make the relay read an unbounded body
- Limit each WebSocket bootstrap message and frame to 64 KiB, room for three of the largest TLS records, and end the tunnel when a client sends more, before any of it reaches the gateway. A frame announcing more is refused from its header. While its gateway is not reading, a tunnel now holds at most one received message, without copying it, and stops reading from its client until the gateway takes it, where before it accepted messages of up to 64 MiB.
- Answer a browser that opens a mailbox URL, the `pj` URL of a Payjoin URI, with `405 Method Not Allowed`, `Allow: POST` and a page saying the URL is meant for a wallet supporting payjoin, instead of an empty `404`. Other unknown `GET` paths get a "Page not found" page, and the "Payjoin Mailroom" name at the top of each page now links to `/` (#55)
- Let each relay client have at most two gateway probes in flight, counting all addresses in an IPv6 /64 as one client, so one client cannot take every probe slot and keep new gateways from being probed. A request over the limit gets `503` with a short `Retry-After`. Clients are told apart by their connection's public peer address, which `serve` now passes to the relay with or without the `access-control` feature; peers on loopback or private addresses, such as a local reverse proxy, are limited only relay-wide.
- Let each relay client have at most 16 OHTTP bootstrap tunnels (CONNECT or WebSocket) open at once, out of the 1024 the relay allows in total, so one client can no longer hold every tunnel and keep other clients from fetching gateway keys. A request over the limit gets the same `503` with `Retry-After` as one over the relay-wide limit. Clients are told apart as for gateway probes: by their connection's public peer address, with an IPv6 /64 counted as one client, and peers on loopback or private addresses limited only relay-wide.
- Send errors the OHTTP gateway finds after decapsulating a request, such as a bad mailbox id, a storage failure or a full mailbox store, in the encapsulated response as RFC 9458 requires, instead of as an unprotected status a relay could also have sent
- Record the status inside an encapsulated OHTTP gateway response in `http_requests_total`, instead of its outer `200`. Gateway errors are counted under the status they are answered with, as before. That status changed only for malformed requests and for storage errors on mailbox writes and v1 responses, as their own entries describe. Long-poll timeouts (`202`) and unknown routes (`404`) are now counted under their own status
- Clients now read an encapsulated `4xx` from the gateway as a fatal error and a `5xx` as a transient one. A receiver that posts a proposal after its v1 sender stopped waiting now gets a fatal `410` and moves to its fallback, where it used to retry
- Keep `PJ_*` environment values as strings, so values such as `007` keep their leading zeros and list values that look like numbers or booleans still split on commas. Trim spaces around comma-separated entries for `acme.domains`, `acme.contact`, `access_control.blocked_regions` and `access_control.blocked_ips`
- Let relay operators accept gateway purposes besides BIP77 with `[ohttp_relay] extra_allowed_purposes` (#2024)
- Return an error instead of panicking on gateway authorities whose host cannot take a default port, such as `/[@j];`, and refuse gateway authorities that carry userinfo, such as `user@example.com`
- Answer an encapsulated request whose bhttp carries an invalid method, authority, path or header with a `400` logged as a warning, instead of a `500` logged as an error, since the request is malformed and the directory is not at fault.
- Create new OHTTP key files readable and writable only by the mailroom's user (mode `0600`) instead of following the umask. Key files that already exist keep their mode.
- Load the OHTTP key file at startup, creating it if it is missing. A key file that can't be read, or isn't 32 bytes, now stops startup with an error instead of a panic or a misleading "File exists".
- Label every encapsulated gateway response `Content-Type: message/ohttp-res`, as RFC 9458 requires
- Cache a gateway that answers its `allowed_purposes` probe without opting in, with a 2xx or a 4xx other than `429`, for an hour instead of a week, so a gateway that opts in later, or briefly answered without its opt-in, is reached again within the hour
- Make room in the relay's cache of 1000 probed gateways by evicting results, those of gateways that did not opt in first and the soonest to expire first, so gateway names a client makes up can no longer keep the relay from probing new gateways. A full cache used to answer every request for a new gateway with `503` until an entry expired. Probes in flight no longer take room in the cache: at most 64 run at once, and a request for a new gateway beyond that gets `503` with a short `Retry-After`
- Ignore `OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE`, and use `telemetry.auth_token` for the OTLP `Authorization` header even when `OTEL_EXPORTER_OTLP_HEADERS` sets one, so mailroom settings take precedence over `OTEL_*` variables. Refuse to start if `telemetry.auth_token` is not a valid HTTP header value, instead of exporting without credentials
- Refuse to start with an error, instead of panicking, when the OTLP metric exporter cannot be built
- Let relay operators pin gateways with `[ohttp_relay] pinned_gateways`. A pinned gateway is forwarded to without probing its opt-in, is never evicted from the gateway cache and never waits for a probe, so requests for other gateways cannot affect it. Each is checked once at startup, with a warning if it does not opt in. The README lists the public mailrooms to pin and how to keep them in sync as one comma-separated `PJ_OHTTP_RELAY__PINNED_GATEWAYS` environment variable
- Use the aws-lc-rs TLS crypto provider instead of ring when no process-wide rustls `CryptoProvider` is installed. This covers every TLS client and server the mailroom builds: the OHTTP relay, the OTLP metrics exporter, access-control list downloads, ACME, and manual TLS. aws-lc-rs prefers the hybrid post-quantum X25519MLKEM768 key exchange and uses classical X25519 with peers that do not support it. An installed provider is still used, unless it supports none of rustls's safe default protocol versions, in which case the mailroom logs a warning and uses aws-lc-rs instead of panicking. Building aws-lc-rs needs a C compiler and, on some targets, CMake.
- Give up on a gateway's opt-in probe after 3 seconds, and on its TCP connection after 2 seconds, where a probe had no time limit of its own, so gateways that never answer cannot hold the relay's probe slots for long. A gateway that cannot be connected to is cached as unreachable for a few seconds, like other connection errors
- Finish a gateway's probe when the client whose request started it disconnects, where that gateway used to stay unreachable through the relay until a restart
- Connect only to publicly routable addresses when probing, forwarding to or tunneling to a gateway. Loopback, private, link-local and other special-purpose addresses are refused after DNS resolution, and the connection is made to the address that was checked, so a gateway name that later resolves to an internal address cannot be used to reach the relay's host or network. Relays built with `serve_manual_tls` still reach any address, for local test networks
- Log a warning naming the gateway and the reason when the relay cannot reach a gateway, where it used to answer `502` without logging why
- Stop logging the relay's whole gateway cache and the client's request headers with every warning or error the relay logs while handling a request
- Answer `503` with `Retry-After` when a gateway's opt-in probe fails with `429`, a `5xx`, a timeout or a connection error, where the relay used to answer `404` as if the gateway had refused. `Retry-After` is the time until the gateway is probed again, which follows the gateway's own `Retry-After`. A gateway that answers its probe without opting in is still answered with `404`
- Bound every request body before buffering it, closing an unbounded-memory read on the OHTTP gateway, the relay, and the V1 routes. The directory reads at most 8192 bytes, the size of an OHTTP-encapsulated BIP77 request, which carries the 7680-byte messages of payjoin 1.4.0 and the 7168-byte messages of earlier versions. The relay reads at most 64 KiB, for every purpose. Over-limit bodies get 413, except V1 senders, who get `original-psbt-rejected`. A V1 request whose body and query, joined by a newline, come to more than 8137 bytes, too large for its receiver to fetch through the gateway, also gets `original-psbt-rejected`. Together these keep every mailbox payload small enough to return through the gateway, where mailbox payloads of up to 64 KiB and V1 requests of any size used to be accepted and cut short in the response that returned them (#1983, #2031)
- Parse short gateway paths such as `/a.io` as a gateway host, and return a parsing error for invalid ones such as `/http:/`, instead of panicking (#1999)
- Report storage errors on mailbox writes and v1 responses with the status mailbox reads already use, instead of `400` for every v1 response error and `500` for every mailbox write error: `500` for a storage failure, `503` for a full mailbox store, and `410` for a v1 response after the sender stopped waiting
- Log a storage failure on a mailbox read or a V1 request once instead of twice
- Send the V1 `original-psbt-rejected` and `unavailable` errors as valid JSON. Their doubled braces, and a space at the end of the `original-psbt-rejected` code, kept senders from reading the error code (#2031)
- Bump payjoin dependency to 1.4.0 (from 1.2.0)

### API Changes

- `config::Config` has a new public field, `ohttp_relay`, so code that builds a `Config` with a struct literal no longer compiles. `Config::new` sets it to its default.
- `key_config::read_server_config` is now `key_config::load_or_create_server_config`, and creates the key file if it is missing.
- `ohttp_relay::Service::new_with_roots` takes the `AllowedPurposes` the relay accepts as a fifth argument, and returns `Result<Self, rustls::Error>`, failing if no usable TLS client config can be built, instead of `Self`.
- `ohttp_relay::GatewayUri` implements `TryFrom<Authority>` instead of `From<Authority>`, and returns an error for an authority whose host cannot take a default port or that carries userinfo. `GatewayUri::new` returns the same errors.
- `telemetry::build_otlp_meter_provider` returns `anyhow::Result<SdkMeterProvider>` instead of `SdkMeterProvider`, failing on an invalid `endpoint` or `auth_token` or an exporter that cannot be built.
- `access_control::spawn_address_list_updater` is no longer public.
- `directory::Service::new` takes, and `key_config::ServerKeyConfig` converts into, an `ohttp::Server` from `bitcoin-ohttp` 0.20 instead of 0.7.
- `config::AcmeConfig::into_rustls_config` returns a `tokio_rustls_acme::AcmeConfig` from `tokio-rustls-acme` 0.10 instead of 0.9.

### API Additions

- Add `tls_server_config`, behind the `_manual-tls` feature, which builds the `RustlsConfig` for `serve_manual_tls` from a DER certificate chain and private key. It advertises HTTP/2 and HTTP/1.1 via ALPN and uses the same crypto provider as the rest of the mailroom.
- Add `ohttp_relay::AllowedPurposes`, the gateway purposes a relay forwards to. `AllowedPurposes::default()` holds BIP77 alone, and `AllowedPurposes::new` adds other purposes to it, returning `ohttp_relay::InvalidPurpose` for one that is not 1 to 255 bytes.
- Add `ohttp_relay::Service::new_with_purposes`, which builds a relay that accepts the given `AllowedPurposes`.
- Add `ohttp_relay::Service::pin_gateways`, which pins gateways as `[ohttp_relay] pinned_gateways` does.
- Add `config::OhttpRelayConfig`, the `[ohttp_relay]` section, with the public fields `extra_allowed_purposes` and `pinned_gateways`.
- The `tower::Service` implementation of `ohttp_relay::Service` no longer requires the request body to implement `Debug`.
- `middleware::MaybePeerIp` and its `Connected` implementation for the mailroom's listener are available without the `access-control` feature.

## 0.1.3

- Enforce `blocked_regions` and `blocked_ips` on the ACME and manual TLS serve paths (#1941)
- Derive the first-boot OHTTP key from the persisted ikm so the served key no longer changes on the first restart (#1930)
- Export only four settled-week counts with no attributes; drop the unique short ID count; persist the weekly buckets; push hourly. Precise per-request metrics are no longer exported (#1754)
- Add a top-level `log_format` key; a `[telemetry]` section no longer switches logs to JSON (#1754)
- Log a heartbeat line with connection pressure: in-flight requests, open bootstrap tunnels, and on Linux the file-descriptor count and soft limit (#1754)
- Bump payjoin dependency to 1.2.0 (from 1.0.0-rc.3)
- Give the telemetry feature an http-client via `opentelemetry-http` and `hyper` instead of `reqwest-rustls`, avoiding a crypto provider mismatch with `ring`
- Update Cargo.toml edition to 2024 (#1874)

## 0.1.2

- Add db entry metrics (#1412)
- Sanitize shortid when storing metrics (#1434)
- Unify mailbox TTL to a single value (#1457)
- Handle Retry-After header for 429 and 503 in gateway prober (#1475)
- Reject post requests over capacity (#1509)
- Track unique shortids seen (#1459)
- Recover from transient accept errors and raise file-descriptor limit (#1608)
- Bump payjoin version to 1.0.0-rc.3 (#1611)
- Delegate http tracing to tower middleware (#1588)
- Enable HTTP/2 multiplexing on relay-directory hop (#1655)
- Bound OHTTP bootstrap tunnel resource usage and export its metrics (#1610)
- Add per-request metrics middleware (#1674)

## 0.1.1

- Implement Directory and its db as a tower-service (#1361)
- Add ACME section for mailroom example config (#1382)
- Add an example `systemd` service (#1393)
- Add mailroom landing page (#1401)
- Update mailroom README description (#1402)
- Make git commit hash optional in landing page (#1408)
- Fold ohttp relay into mailroom (#1409)

## 0.1.0

Initial release of payjoin-mailroom (combining payjoin-directory and ohttp-relay).

- Implement unified service routing via axum (#1232)
- Prevent relay/gateway self-loop detection (#1232)
- Use tokio_listener for flexible binding (#1232)
- Add testing coverage (#1285)
- Add standalone metrics service (#1296)
- Add ACME certificate management (#1315)
- Fix metrics spawn in `serve_acme` (#1317)
- Replace Prometheus metrics with OpenTelemetry API (#1327)
- Add support for release tags when publishing a docker image (#1331)
- Clear V1 payload from memory after first read (#1335)
- Gate V1 protocol behind runtime feature flag (#1336)
- Add GeoIP region filtering and address blocklist (#1337)
- Add payjoin-mailroom to test_local.sh (#1339)
- Add supported versions to /health response (#1348)
