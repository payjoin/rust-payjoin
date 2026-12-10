### Bug Fixes

- `OhttpKeys::decode` refuses a key configuration whose KEM is not
  DHKEM(secp256k1, HKDF-SHA256). In a build with the `ohttp` crate's
  ML-KEM support on, such as one that also links `payjoin-mailroom`, an
  ML-KEM-768 configuration used to decode, and then `to_bytes` and
  `Display` panicked.

### API Additions

- Add `OhttpKeysError::UnsupportedKem`, the error `OhttpKeys::decode`
  returns for a key configuration whose KEM is not DHKEM(secp256k1,
  HKDF-SHA256). `decode` checks the KEM before decoding, so it returns
  this error whichever KEMs the `ohttp` crate was built with.
