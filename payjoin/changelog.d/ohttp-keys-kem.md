### API Additions

- Add `OhttpKeysError::UnsupportedKem`. `OhttpKeys::decode` returns it
  for a key configuration whose KEM is not DHKEM(secp256k1,
  HKDF-SHA256), such as a directory's ML-KEM-768 configuration, where
  it returned `OhttpKeysError::Decode`. `decode` checks the KEM before
  decoding, so the error is the same whichever KEMs the `ohttp` crate
  was built with. In a build where the crate supports ML-KEM, such as
  one that also links `payjoin-mailroom`, an ML-KEM-768 configuration
  would otherwise decode and then make `to_bytes` and `Display` panic.
