# Releasing the payjoin-rn npm package

Follow the [shared bindings release instructions](../RELEASING.md) for
version bumps, registry configuration, and tagging. One
`payjoin-ffi-<version>` tag releases every binding.

## Versioning

`package.json` uses the common FFI version. Keep both version entries in
`package-lock.json` synchronized; `contrib/release/bump.sh` sets them.

## Package checks

The React Native workflow builds Android on Linux and both platforms on
macOS, and typechecks the generated bindings. On a release, it packs the
tarball on macOS with `contrib/pack.sh` from the native workflow's
libraries and checks that the tarball carries them byte for byte. The
publishing job attests the tarball and publishes it through npm trusted
publishing in the `release` environment.

The shared GitHub release includes the tarball and the libraries in it,
listed in `SHA256SUMS`. Verify the registry version, its provenance
badge, and `gh attestation verify FILE -R payjoin/rust-payjoin`.
