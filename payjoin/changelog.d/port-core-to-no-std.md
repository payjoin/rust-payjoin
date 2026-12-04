### Features

- Make the v1 and v2 protocol cores available without Rust's standard
  library for embedded and other `no_std` targets. These builds require an
  allocator: disable default features and enable `alloc,v1` or `alloc,v2` for
  the corresponding protocol. Default features are unchanged, and the v2
  OHTTP and HTTP client integrations (`v2-ohttp` and `io`) still require
  `std` (#1615)
