### API Changes

- A `Uri` with a malformed `pj` or `pjos` now parses as a URI that does not
  request payjoin, so `check_pj_supported` reports it unsupported and the
  wallet can pay it without payjoin. It used to fail the whole parse. Use
  `PjParam::from_uri` to see why the payjoin parameters were rejected. A URI
  that requires payjoin with `req-pj` or `req-pjos` is still rejected, since
  it cannot be paid without it.

### API Additions

- Add `PjParam::from_uri`, behind the new `bitcoin-uri` feature, which reads
  the payjoin endpoint off a parsed `bitcoin_uri::Uri`. A malformed `pj` or
  `pjos` is an error from this call rather than from the URI parse.
