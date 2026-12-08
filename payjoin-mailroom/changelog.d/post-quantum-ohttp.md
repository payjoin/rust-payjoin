- Serve BIP 77's post-quantum OHTTP. The gateway holds an ML-KEM-768 key
  configuration beside the secp256k1 one and accepts a request to the
  ML-KEM key nested inside a request to the secp256k1 key. The ML-KEM key
  is stored as `2.ikm` in the OHTTP key directory and is created on the
  first start after upgrading.
- Serve the key configuration list at
  `/.well-known/ohttp-gateway?config_list`, directly and through OHTTP.
  The bare path still serves the secp256k1 configuration alone.
