{
  description = "rust-payjoin";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";
    nixpkgs-unstable.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane.url = "github:ipetkov/crane";
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nix2container = {
      url = "github:nlewo/nix2container";
    };
    pyproject-nix = {
      url = "github:pyproject-nix/pyproject.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    uv2nix = {
      url = "github:pyproject-nix/uv2nix";
      inputs.pyproject-nix.follows = "pyproject-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    pyproject-build-systems = {
      url = "github:pyproject-nix/build-system-pkgs";
      inputs.pyproject-nix.follows = "pyproject-nix";
      inputs.uv2nix.follows = "uv2nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      nixpkgs-unstable,
      flake-utils,
      rust-overlay,
      crane,
      treefmt-nix,
      nix2container,
      pyproject-nix,
      uv2nix,
      pyproject-build-systems,
    }:
    {
      nixosModules.payjoin-mailroom = import ./nix/modules/payjoin-mailroom.nix self;
    }
    // flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [
            rust-overlay.overlays.default
            (final: prev: {
              dart = nixpkgs-unstable.legacyPackages.${system}.dart;
              # From unstable so it keeps pace with the rustdoc JSON format
              # emitted by rust-overlay's latest stable toolchain; the
              # release-branch nixpkgs version lags too far behind.
              cargo-semver-checks = nixpkgs-unstable.legacyPackages.${system}.cargo-semver-checks;
              rustToolchains = {
                msrv = prev.rust-bin.stable.${msrv-version}.default;
                stable = prev.rust-bin.stable.latest.default;
                nightly = prev.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
              };
            })
          ];
        };

        msrv-version = "1.85.0";
        # Rust version used to build release artifacts.
        release-version = "1.85.1";

        nginxWithStream = pkgs.nginxMainline.overrideAttrs (oldAttrs: {
          configureFlags = oldAttrs.configureFlags ++ [
            "--with-stream"
            "--with-stream_ssl_module"
            "--error-log-path=/dev/null"
          ];
        });
        rustVersions =
          with pkgs.rust-bin;
          builtins.mapAttrs
            (
              _name: rust-bin:
              rust-bin.override {
                extensions = [
                  "rust-src"
                  "rustfmt"
                  "llvm-tools-preview"
                ];
              }
            )
            {
              msrv = stable.${msrv-version}.default;
              stable = stable.latest.default;
              nightly = fromRustupToolchainFile ./rust-toolchain.toml;
            };

        # Use crane to define nix packages for the workspace crate
        # based on https://crane.dev/examples/quick-start-workspace.html
        # default to nightly rust toolchain in crane, mainly due to rustfmt difference
        craneLibVersions = builtins.mapAttrs (
          name: rust-bin: (crane.mkLib pkgs).overrideToolchain (_: rust-bin)
        ) rustVersions;

        src = nixpkgs.lib.cleanSourceWith {
          src = ./.;
          filter =
            path: type:
            (builtins.match ".*nginx.conf.template$" path != null)
            || (builtins.match ".*payjoin-mailroom/README\\.md$" path != null)
            || (builtins.match ".*\\.mmdb$" path != null)
            || (builtins.match ".*\\.html$" path != null)
            || (builtins.match ".*fuzz_targets/.*\\.jsonl$" path != null)
            || (builtins.match ".*payjoin/tests/vectors/bip77-pq-vectors\\.json$" path != null)
            || (builtins.match ".*payjoin/tests/vectors/payjoin-1\\.3\\.0-messages\\.json$" path != null)
            || (builtins.match ".*payjoin/tests/vectors/payjoin-1\\.3\\.0-sessions\\.json$" path != null)
            || (craneLibVersions.msrv.filterCargoSources path type);
          name = "source";
        };
        cargoLock = rec {
          default = recent; # see also #454
          recent = ./Cargo-recent.lock;
          minimal = ./Cargo-minimal.lock;
          msrv = minimal;
          stable = default;
          nightly = recent;
        };

        vendoredDeps = builtins.mapAttrs (
          name: _:
          craneLibVersions.stable.vendorCargoDeps {
            cargoLock = cargoLock.${name};
            inherit src;
          }
        ) craneLibVersions;

        commonArgs = {
          inherit src;
          strictDeps = true;

          # provide fallback name & version for workspace related derivations
          # this is mainly to silence warnings from crane about providing a stub
          # value overridden in per-crate packages with info from Cargo.toml
          pname = "workspace";
          version = "no-version";

          # tell bitcoind crate not to try to download during build
          BITCOIND_SKIP_DOWNLOAD = 1;
        };

        # Per-toolchain common args that include pre-vendored deps
        commonArgsFor =
          name:
          commonArgs
          // {
            cargoVendorDir = vendoredDeps.${name};
          };

        # use nix-ci profile for fast checks
        ciArgsFor =
          name:
          commonArgsFor name
          // {
            CARGO_PROFILE = "nix-ci";
          };

        cargoArtifacts = builtins.mapAttrs (
          name: craneLib:
          craneLib.buildDepsOnly (
            commonArgsFor name
            // {
              name = "workspace-deps-${name}";
              cargoLock = cargoLock.${name};
            }
          )
        ) craneLibVersions;
        # use nix-ci profile for cargo artifacts
        cargoArtifactsCi = builtins.mapAttrs (
          name: craneLib:
          craneLib.buildDepsOnly (
            ciArgsFor name
            // {
              name = "workspace-deps-ci-${name}";
              cargoLock = cargoLock.${name};
            }
          )
        ) craneLibVersions;

        treefmtEval = treefmt-nix.lib.evalModule pkgs ./treefmt.nix;

        fileSetForCrate =
          subdir:
          pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./Cargo.toml
              (craneLibVersions.msrv.fileset.commonCargoSources subdir)
            ];
          };

        packages =
          builtins.mapAttrs
            (
              name: extraArgs:
              # build packages with MSRV toolchain by default, since the builds are
              # mostly for testing purposes
              craneLibVersions.msrv.buildPackage (
                commonArgsFor "msrv"
                // craneLibVersions.msrv.crateNameFromCargoToml {
                  cargoToml = builtins.toPath "${./.}/${name}/Cargo.toml";
                }
                // {
                  cargoLock = cargoLock.msrv;
                  cargoArtifacts = cargoArtifacts.msrv;
                  doCheck = false; # skip testing, since that's done in a separate flake check
                  cargoExtraArgs = "--locked -p ${name} ${extraArgs}";
                  inherit src;
                }
              )
            )
            {
              "payjoin" = "--features v2";
              "payjoin-cli" = "--features v1,v2";
              "payjoin-mailroom" = "--features access-control,acme,telemetry";
            };

        # nix2container for building OCI/Docker images
        nix2containerPkgs = nix2container.packages.${system};

        # Helper to create a container image for a package
        mkContainerImage =
          name: pkg: tag:
          let
            releasePkg = pkg.overrideAttrs (final: prev: { CARGO_PROFILE = "release"; });
          in
          nix2containerPkgs.nix2container.buildImage {
            inherit tag;
            name = "docker.io/payjoin/${name}";
            copyToRoot = pkgs.buildEnv {
              name = "root";
              paths = [ releasePkg ];
              pathsToLink = [ "/bin" ];
            };
            config = {
              entrypoint = [ (pkgs.lib.getExe' releasePkg name) ];
            };
            maxLayers = 50;
          };

        containerImages =
          let
            envTag = builtins.getEnv "IMAGE_TAG";
            tag =
              if envTag == "master" then
                self.shortRev
              else if envTag != "" then
                envTag
              else
                self.shortRev or "dirty";
          in
          {
            "payjoin-mailroom-image" = mkContainerImage "payjoin-mailroom" packages.payjoin-mailroom tag;
          };

        # The default sdk_10_0 resolves to the source-built VMR, whose binaries
        # are not reliably in the public nix cache on any platform (the pinned
        # nixpkgs rev's VMR is unbuilt on hydra): every uncached realization
        # compiles the entire .NET SDK from source (~25 min on Linux CI runners,
        # hours on macOS). Use the Microsoft-binary SDK everywhere.
        dotnetSdk = pkgs.dotnetCorePackages.sdk_10_0_1xx-bin;

        devShells = builtins.mapAttrs (
          _name: craneLib:
          craneLib.devShell {
            packages =
              with pkgs;
              [
                cargo-edit
                cargo-nextest
                cargo-watch
                rust-analyzer
                cargo-fuzz
                bzip2 # needed for some machines to have access to libzip at runtime
                codespell
                git
              ]
              ++ pkgs.lib.optionals (!pkgs.stdenv.isDarwin) [
                cargo-llvm-cov
              ];
            BITCOIND_EXE = pkgs.lib.getExe' pkgs.bitcoind "bitcoind";
            BITCOIND_SKIP_DOWNLOAD = 1;
          }
        ) craneLibVersions;

        # uv2nix: load the Python workspace from payjoin-ffi/python/uv.lock
        pythonWorkspace = uv2nix.lib.workspace.loadWorkspace {
          workspaceRoot = ./payjoin-ffi/python;
        };

        pythonOverlay = pythonWorkspace.mkPyprojectOverlay {
          sourcePreference = "wheel";
        };

        pythonSet =
          (pkgs.callPackage pyproject-nix.build.packages {
            python = pkgs.python3;
          }).overrideScope
            (
              nixpkgs.lib.composeManyExtensions [
                pyproject-build-systems.overlays.wheel
                pythonOverlay
              ]
            );

        # Build a virtualenv with dependency groups from uv.lock, excluding the payjoin package, which is built separately
        pythonVenv = pythonSet.mkVirtualEnv "payjoin-python-dev-env" (
          builtins.removeAttrs pythonWorkspace.deps.all [ "payjoin" ]
        );

        # Rust toolchain for the javascript dev shell: msrv pinned to match
        # payjoin-ffi/javascript build requirements, with wasm32 target added
        # so cargo can build per-arch artifacts under nix (rustup target add
        # is a no-op against a nix-provided toolchain).
        jsRustToolchain = pkgs.rust-bin.stable.${msrv-version}.default.override {
          extensions = [
            "rust-src"
            "rustfmt"
            "llvm-tools-preview"
          ];
          targets = [ "wasm32-unknown-unknown" ];
        };

        javascriptDevShell = pkgs.mkShell {
          name = "javascript-dev";
          packages = with pkgs; [
            jsRustToolchain
            nodejs
            # Version must match the wasm-bindgen crate locked in
            # payjoin-ffi/javascript/rust_modules/wasm/Cargo.lock.
            wasm-bindgen-cli_0_2_108
            # secp256k1-sys build.rs invokes cc-rs for the wasm32-unknown-unknown
            # target; cc-rs defaults to clang for wasm and needs llvm-ar.
            llvmPackages.clang-unwrapped
            llvmPackages.bintools-unwrapped
            lld
            bzip2 # needed for some machines to have access to libzip at runtime
          ];
          CC_wasm32_unknown_unknown = "${pkgs.llvmPackages.clang-unwrapped}/bin/clang";
          AR_wasm32_unknown_unknown = "${pkgs.llvmPackages.bintools-unwrapped}/bin/llvm-ar";
        };

        # Rust toolchain for the react-native dev shell: msrv, with the
        # targets in payjoin-ffi/react-native/ubrn.config.yaml (rustup target
        # add is a no-op against a nix-provided toolchain). iOS builds only
        # on Darwin.
        reactNativeRustToolchain = pkgs.rust-bin.stable.${msrv-version}.default.override {
          extensions = [
            "rust-src"
            "rustfmt"
          ];
          targets = [
            "aarch64-linux-android"
            "armv7-linux-androideabi"
            "i686-linux-android"
            "x86_64-linux-android"
          ]
          ++ pkgs.lib.optionals pkgs.stdenv.isDarwin [
            "aarch64-apple-ios"
            "aarch64-apple-ios-sim"
          ];
        };

        # The iOS build runs Xcode's xcodebuild and clang. A shell with nix's
        # compiler exports nix's Apple SDK, which hides Xcode's, so on Darwin
        # the shell carries no compiler of its own. The toolchain still puts
        # nix's clang wrapper first on PATH, which adds macOS flags to every
        # compile and link, so the iOS targets name Xcode's clang outright.
        reactNativeDevShell = (if pkgs.stdenv.isDarwin then pkgs.mkShellNoCC else pkgs.mkShell) (
          {
            name = "react-native-dev";
            packages = with pkgs; [
              reactNativeRustToolchain
              nodejs
              cargo-ndk
              bzip2 # needed for some machines to have access to libzip at runtime
            ];
            ANDROID_NDK_HOME = "${androidNdk}/libexec/android-sdk/ndk-bundle";
          }
          // pkgs.lib.optionalAttrs pkgs.stdenv.isDarwin {
            CC_aarch64_apple_ios = "/usr/bin/clang";
            CC_aarch64_apple_ios_sim = "/usr/bin/clang";
            CARGO_TARGET_AARCH64_APPLE_IOS_LINKER = "/usr/bin/clang";
            CARGO_TARGET_AARCH64_APPLE_IOS_SIM_LINKER = "/usr/bin/clang";
            # Without it Xcode's clang builds the C dependencies for the
            # SDK's own iOS version, newer than an app links for. 13.0 is
            # the native contract's floor (contrib/native/build.sh).
            IPHONEOS_DEPLOYMENT_TARGET = "13.0";
          }
        );

        dartDevShell = pkgs.mkShell {
          name = "dart-dev";
          packages =
            with pkgs;
            [
              rustVersions.msrv
              dart
              bzip2
              curl
              jq
              rsync
            ]
            ++ lib.optionals pkgs.stdenv.isLinux [
              pkg-config
              openssl
              clang
            ];
          BITCOIND_EXE = pkgs.lib.getExe' pkgs.bitcoind "bitcoind";
          BITCOIND_SKIP_DOWNLOAD = 1;
        };

        csharpDevShell = pkgs.mkShell {
          name = "csharp-dev";
          packages =
            with pkgs;
            [
              rustVersions.msrv
              dotnetSdk
              bzip2
            ]
            ++ lib.optionals pkgs.stdenv.isLinux [
              pkg-config
              openssl
              clang
            ];
          DOTNET_ROOT = "${dotnetSdk}/share/dotnet";
          DOTNET_CLI_TELEMETRY_OPTOUT = "1";
          BITCOIND_EXE = pkgs.lib.getExe' pkgs.bitcoind "bitcoind";
          BITCOIND_SKIP_DOWNLOAD = 1;
        };

        kotlinDevShell = pkgs.mkShell {
          name = "kotlin-dev";
          packages =
            with pkgs;
            [
              rustVersions.msrv
              jdk21
              python3
              bzip2
            ]
            ++ lib.optionals pkgs.stdenv.isLinux [
              pkg-config
              openssl
              clang
            ];
          BITCOIND_EXE = pkgs.lib.getExe' pkgs.bitcoind "bitcoind";
          BITCOIND_SKIP_DOWNLOAD = 1;
        };

        # Rust toolchain for the python dev shell: msrv pinned to match
        # payjoin-ffi/python build requirements, with per-arch targets added
        # so cargo can build artifacts under nix for payjoin-ffi/python/scripts/generate_bindings.sh
        # (rustup target add is a no-op against a nix-provided toolchain).
        pythonRustToolchain = pkgs.rust-bin.stable.${msrv-version}.default.override {
          extensions = [
            "rust-src"
            "rustfmt"
            "llvm-tools-preview"
          ];
          targets =
            # On Darwin the native test builds lipo both arches.
            pkgs.lib.optionals pkgs.stdenv.isDarwin [
              "aarch64-apple-darwin"
              "x86_64-apple-darwin"
            ]
            ++ pkgs.lib.optionals pkgs.stdenv.isLinux [
              "x86_64-unknown-linux-gnu"
            ];
        };

        pythonDevShell = pkgs.mkShell {
          name = "python-dev";
          packages =
            with pkgs;
            [
              pythonVenv
              uv
              pythonRustToolchain
              bzip2 # needed for some machines to have access to libzip at runtime
              # Provides the wheel CLI; the uv2nix venv omits build backends.
              python3Packages.wheel
            ]
            ++ lib.optionals pkgs.stdenv.isLinux [
              pkg-config
              openssl
              clang
              # Applies the manylinux platform tag the release wheel satisfies;
              # PyPI rejects raw linux_x86_64 wheels.
              auditwheel
              # build-wheel.sh compares the packed library with its input.
              unzip
            ];

          env = {
            # Prevent uv from downloading Python or managing the venv itself, nix provides both;
            UV_NO_SYNC = "1";
            UV_PYTHON_DOWNLOADS = "never";
          };
          BITCOIND_EXE = pkgs.lib.getExe' pkgs.bitcoind "bitcoind";
          BITCOIND_SKIP_DOWNLOAD = 1;

          shellHook = ''
            # to avoid host/global Python path leaking into the Nix env
            unset PYTHONPATH
          '';
        };

        # Release builds of the payjoin-ffi native library through
        # contrib/native/build.sh. The tools come from unstable: the release
        # branch only has zig 0.15, and 0.17 regressed the iOS Mach-O linker.
        unstablePkgs = nixpkgs-unstable.legacyPackages.${system};

        nativeRustToolchain = pkgs.rust-bin.stable.${release-version}.minimal.override {
          targets = [
            "aarch64-apple-ios"
            "aarch64-apple-ios-sim"
            "aarch64-unknown-linux-gnu"
            "x86_64-unknown-linux-gnu"
            "aarch64-apple-darwin"
            "x86_64-apple-darwin"
            "aarch64-pc-windows-msvc"
            "x86_64-pc-windows-msvc"
            "aarch64-linux-android"
            "armv7-linux-androideabi"
            "i686-linux-android"
            "x86_64-linux-android"
          ];
        };

        # The NDK and the SDK parts it pulls in are unfree, so they come from
        # an instance used for nothing else.
        androidPkgs = import nixpkgs-unstable {
          inherit system;
          config = {
            android_sdk.accept_license = true;
            allowUnfree = true;
          };
        };

        androidNdk =
          (androidPkgs.androidenv.composeAndroidPackages {
            includeNDK = true;
            ndkVersions = [ "29.0.14206865" ];
          }).ndk-bundle;

        nativeDevShell = pkgs.mkShell {
          name = "native";
          packages = with unstablePkgs; [
            nativeRustToolchain
            zig_0_16
            # nixpkgs wraps cargo-zigbuild with its default zig, 0.17.
            (cargo-zigbuild.override { zig = zig_0_16; })
            xwin
            # The Windows targets compile C with clang-cl, archive with
            # llvm-lib and link with lld-link.
            llvmPackages_21.clang-unwrapped
            llvmPackages_21.lld
            llvmPackages_21.llvm
          ];
        };

        # Only the Android builds fetch the NDK.
        nativeAndroidDevShell = nativeDevShell.overrideAttrs {
          name = "native-android";
          ANDROID_NDK_HOME = "${androidNdk}/libexec/android-sdk/ndk-bundle";
        };

        simpleCheck =
          args:
          pkgs.stdenvNoCC.mkDerivation (
            {
              doCheck = true;
              dontFixup = true;
              installPhase = "mkdir $out";
            }
            // args
          );

        dummySrc = pkgs.runCommand "dummy src" { } "mkdir $out";
        checkSuite =
          name: buildInputs:
          simpleCheck {
            inherit name;
            inherit buildInputs;
            src = dummySrc;
          };

        # Pinned tooling for the contrib/release scripts, so they run
        # identically under `nix develop .#release -c` locally and in CI.
        releaseDevShell = pkgs.mkShell {
          name = "release";
          packages = with pkgs; [
            rustToolchains.stable
            cargo-semver-checks
            jq
            gnupg
            curl
            git
            gnugrep
            gnused
            gawk
            coreutils
          ];
        };
      in
      {
        packages =
          packages
          // containerImages
          // {
            nginx-with-stream = nginxWithStream;
          };
        devShells = devShells // {
          default = devShells.nightly;
          release = releaseDevShell;
          python = pythonDevShell;
          javascript = javascriptDevShell;
          react-native = reactNativeDevShell;
          csharp = csharpDevShell;
          dart = dartDevShell;
          kotlin = kotlinDevShell;
          native = nativeDevShell;
          native-android = nativeAndroidDevShell;
        };
        formatter = treefmtEval.config.build.wrapper;
        checks =
          (pkgs.lib.mapAttrs' (
            name: craneLib:
            (pkgs.lib.nameValuePair "payjoin-workspace-nextest-${name}" (
              craneLib.cargoNextest (
                ciArgsFor name
                // {
                  name = "payjoin-workspace-nextest-${name}";
                  cargoLock = cargoLock.${name};
                  cargoArtifacts = cargoArtifactsCi.${name};
                  partitions = 1;
                  partitionType = "count";
                  cargoExtraArgs = "--locked --workspace --all-features --exclude payjoin-fuzz";
                  BITCOIND_EXE = nixpkgs.lib.getExe' pkgs.bitcoind "bitcoind";
                  NGINX_EXE = nixpkgs.lib.getExe' nginxWithStream "nginx";
                  nativeBuildInputs = [ nginxWithStream ];
                  doInstallCargoArtifacts = false;
                }
              )
            ))
          ) craneLibVersions

          )
          // {
            payjoin-workspace-machete = craneLibVersions.nightly.mkCargoDerivation (
              ciArgsFor "nightly"
              // {
                pname = "payjoin-workspace-machete";
                cargoLock = cargoLock.nightly;
                cargoArtifacts = cargoArtifactsCi.nightly;
                nativeBuildInputs = [ pkgs.cargo-machete ];
                buildPhaseCargoCommand = "";
                checkPhaseCargoCommand = "cargo machete";
                doCheck = true;
              }
            );

            payjoin-workspace-clippy = craneLibVersions.nightly.cargoClippy (
              ciArgsFor "nightly"
              // {
                cargoLock = cargoLock.nightly;
                cargoArtifacts = cargoArtifactsCi.nightly;
                cargoClippyExtraArgs = "--all-targets --all-features --keep-going -- --deny warnings";
              }
            );

            payjoin-workspace-doc = craneLibVersions.nightly.cargoDoc (
              ciArgsFor "nightly"
              // {
                cargoLock = cargoLock.nightly;
                cargoArtifacts = cargoArtifactsCi.nightly;
              }
            );

            payjoin-workspace-fmt = craneLibVersions.nightly.cargoFmt (
              ciArgsFor "nightly"
              // {
                inherit src;
                # cargoLock = cargoLock.nightly;
              }
            );

            formatting = treefmtEval.config.build.check self;

            quick = checkSuite "quick" (
              with self.outputs.checks.${system};
              [
                formatting
              ]
            );

            slow = checkSuite "slow" (
              with self.outputs.checks.${system};
              [
                nightly
                stable
                msrv
              ]
            );

            nightly = checkSuite "nightly" (
              with self.outputs.checks.${system};
              [
                payjoin-workspace-nextest-nightly
              ]
            );

            stable = checkSuite "stable" (
              with self.outputs.checks.${system};
              [
                payjoin-workspace-nextest-stable
              ]
            );

            msrv = checkSuite "msrv" (
              with self.outputs.checks.${system};
              [
                payjoin-workspace-nextest-msrv
              ]
              ++ pkgs.lib.attrValues (
                builtins.mapAttrs (
                  _name: pkg:
                  pkg.overrideAttrs (
                    final: prev: {
                      CARGO_PROFILE = "nix-ci";
                      cargoArtifacts = cargoArtifactsCi.msrv;
                    }
                  )
                ) packages
              )
            );

            maintenance = checkSuite "maintenance" (
              with self.outputs.checks.${system};
              [
                payjoin-workspace-machete
                payjoin-workspace-clippy
                payjoin-workspace-doc
                formatting
              ]
            );
          };
      }
    );
}
