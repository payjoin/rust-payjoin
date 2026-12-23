### Bug Fixes

- `OhttpKeys::decode` also reads an RFC 9458 `application/ohttp-keys`
  list, the form BIP 77 directories serve their keys in, and takes the
  first DHKEM(secp256k1, HKDF-SHA256) configuration in it that decodes. A
  single configuration without a length prefix decodes as before.
