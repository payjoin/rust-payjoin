### Bug Fixes

- Fix `Url::parse_host` for some stray correctness bugs that may have
  parsed some urls incorrectly by switching from using our hand-rolled
  url parser to be replaced with rust's own `core::net::Ipv4Addr/Ipv6Addr`.
