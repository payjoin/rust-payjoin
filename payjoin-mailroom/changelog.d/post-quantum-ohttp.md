- Serve BIP 77's post-quantum OHTTP. The gateway holds an ML-KEM-768 key
  configuration beside the secp256k1 one and accepts a request to the
  ML-KEM key nested inside a request to the secp256k1 key. An inner
  request the gateway can't open with the ML-KEM key is refused with the
  RFC 9458 key rejection problem document, as an outer request is. One
  it opens but won't serve, such as one that isn't a mailbox request, is
  refused in the inner response. The ML-KEM key is stored as `2.ikm` in
  the OHTTP key directory and is created on the first start after
  upgrading.
- Serve the key configuration list at
  `/.well-known/ohttp-gateway?config_list`, directly and through OHTTP.
  The bare path still serves the secp256k1 configuration alone.
- The mailroom refuses to start if a missing `2.ikm` cannot be created.
  Operators whose OHTTP key directory is read-only, such as a mounted
  secret, must add a 32-byte random `2.ikm` before upgrading.
- Load and create each OHTTP key file on its own, so a start after
  deleting `1.ikm` to rotate the secp256k1 key no longer fails because
  `2.ikm` exists. A key file that can't be read, or isn't 32 bytes, now
  stops startup with an error instead of a panic or a misleading
  "File exists".
- Answer a nested request whose inner response is too large to encode
  with an encapsulated `500` inside the nested response, as a request
  that isn't nested is answered, instead of with an outer `500`.

### API Changes

- `key_config::read_server_config` is now
  `key_config::load_or_create_server_config`, and creates whichever key
  file is missing.
