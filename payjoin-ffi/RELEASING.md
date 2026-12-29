# Releasing the language bindings

Python, JavaScript, React Native, C#, and Dart share the `payjoin-ffi`
version and are released together from one signed tag,
`payjoin-ffi-<version>`. The first shared release is
`payjoin-ffi-0.25.0`; React Native joins with the first tag after
`payjoin-ffi-0.27.0`. Kotlin has no published
package yet; the tag only runs its checks. The `payjoin-ffi` crate itself
is not published to crates.io.

## Versions

`payjoin-ffi/Cargo.toml` holds the shared version. Each package manifest
repeats it:

| Manifest                    | Carries                   |
| --------------------------- | ------------------------- |
| `python/pyproject.toml`     | version, PEP 440 spelling |
| `javascript/package.json`   | `version`                 |
| `react-native/package.json` | `version`                 |
| `dart/pubspec.yaml`         | `version`                 |
| `csharp/Payjoin.csproj`     | `Version`                 |

Pre-releases are `-rc.N` only; Python spells `0.26.0-rc.1` as `0.26.0rc1`,
and npm publishes pre-releases to the `next` dist-tag. The wrapped
`payjoin` release is not part of the version; the changelog entry names
it, and `payjoin-ffi/Cargo.toml` requires exactly that version. Every
release bumps the version, including one that only changes the wrapped
core.

Prepare the bump PR with:

```shell
nix develop .#release -c contrib/release/bump.sh --no-lock payjoin-ffi X.Y.Z
```

It sets the version in `payjoin-ffi/Cargo.toml`, the five package
manifests, `python/uv.lock`, `javascript/package-lock.json` and
`react-native/package-lock.json`, moves
the fragments in `payjoin-ffi/changelog.d/` into a new section of
`payjoin-ffi/CHANGELOG.md` whose first entry names the wrapped `payjoin`
release, opens a section in the Python, JavaScript, React Native and Dart changelogs with a stock entry
pointing at it followed by that language's `changelog.d/` fragments,
deletes the fragments it moved, and fills in the `0.0.0-unreleased`
placeholders in `payjoin-ffi/src`, such as `Deprecated since payjoin
0.0.0-unreleased`, with the version each names. If more fragments land
before the tag, run it again at the same version to move them into the
release's sections. The lock file step calls
`cargo +nightly`, which the release shell lacks, so pass `--no-lock`
there, then run `contrib/update-lock-files.sh` from a rustup shell and
`contrib/release/check-invariants.sh payjoin-ffi` again.

`payjoin-ffi/CHANGELOG.md` is the canonical changelog and becomes the
GitHub release body; pull requests add fragments to
`payjoin-ffi/changelog.d/` as they do for the release crates. The
Python, JavaScript, React Native and Dart changelogs record only changes
specific to those languages, from fragments in
`payjoin-ffi/python/changelog.d/`, `payjoin-ffi/javascript/changelog.d/`,
`payjoin-ffi/react-native/changelog.d/` and `payjoin-ffi/dart/changelog.d/`,
respectively, and link to it; pub.dev displays Dart's. C# changes go in
the shared `payjoin-ffi/changelog.d/` directory. Check the manifests
agree with:

```shell
nix develop .#release -c contrib/release/bindings-version.sh
```

## Registry configuration

Before the first shared tag, point each trusted publisher at the new
workflow, keeping the existing package identities: PyPI, npm, and NuGet
use workflow `bindings-release.yml` and environment `release`; pub.dev
[automated publishing] uses tag pattern `payjoin-ffi-{{version}}` and
environment `release`. The npm package `payjoin-rn` takes the same
trusted publisher as `payjoin`. Keep required reviewers on the `release`
environment, and allow `payjoin-ffi-*` in the repository's tag rules.

## Publishing

1. Publish the wrapped `payjoin` release first. Dart consumers build the
   bindings from source against it on crates.io.
2. Merge the bump PR and confirm every binding workflow is green on master.
3. Create the signed tag with a key in `contrib/release/keys/`:

   ```shell
   nix develop .#release -c contrib/release/tag.sh payjoin-ffi
   ```

   The script checks that the manifests agree, that the lockfiles and
   changelog match, that the core is published, and that HEAD is on
   master. `tag.sh --bindings` selects the same tag alongside any pending
   crate tags. Push the tag it prints.

4. The `Release language bindings` run verifies the tag, builds and smoke
   tests every language, then pauses five publish jobs on the `release`
   environment. Approve the pending deployment once; it covers all five
   jobs. Each registry is published with OIDC from the tested
   artifacts, except PyPI, whose publish step is disabled.
5. Once the builds pass, without waiting for the approval or the
   registries, the run creates the GitHub release from the tested
   artifacts. It attaches the wheels, both npm tarballs, NuGet package,
   staged Dart package, every native library as
   `payjoin_ffi-<version>-<target>.<ext>`, and one `SHA256SUMS` covering
   them all. The wheels, the React Native package, the NuGet package
   and the Dart package carry those same native libraries, byte for byte. Verify an install from
   npm, NuGet and pub.dev and check provenance with
   `gh attestation verify FILE -R payjoin/rust-payjoin`. Optionally sign
   `SHA256SUMS` locally and upload `SHA256SUMS.asc`; no signing key
   reaches a runner.

## If a publish job fails

Each registry has its own job, so use **Re-run failed jobs** on the same
run and approve the environment again. The re-run publishes from the same
tested artifacts and leaves the GitHub release and the registries that
already succeeded alone. Never move a published tag or replace a
published package; fix forward with a new version.

[automated publishing]: https://dart.dev/tools/pub/automated-publishing
