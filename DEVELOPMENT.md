# Development

## Prerequisites

- [mise](https://mise.jdx.dev/) manages the pinned toolchain: .NET SDK `10.0.405` (also pinned in `global.json`), Go `1.26.5`, and conda-forge OpenSSH `10.5p1`.
- The test project builds its Go SSH fixture during `dotnet build`, so mise with Go available is required.
- Unix commands are required by the test suite. CI runs on `ubuntu-latest`; native Windows has not been verified.
- On macOS, install the Xcode Command Line Tools once before building OpenSSH: `xcode-select --install`. OpenSSL 3 from Homebrew is optional; without it the build uses the system LibreSSL.

## Setup

Run from the repository root:

```sh
mise trust
mise install
mise run install-openssh
```

`mise run install-openssh` runs `scripts/install-openssh-sandboxless.sh`:

- On macOS it builds the pinned OpenSSH version with `--with-sandbox=no` into `.tools/openssh`. The sandbox is disabled because some agent environments deny sshd's nested `sandbox_init()` call. This build is only for the loopback test fixture; do not use it as a general-purpose or production `sshd`.
- On Linux it is a no-op, and the mise-managed or system OpenSSH is used.

The commands below assume mise has activated the pinned tools on your `PATH`, or prefix them with `mise exec --`.

## Build and Test

```sh
dotnet build
dotnet test --no-build --verbosity normal
```

`dotnet build` also builds the Go SSH test server in `Surfus.Shell.Tests/testserver`.

The test suite contains unit tests plus integration tests that require local SSH servers:

- Integration tests start local SSH servers. Most use the bundled Go SSH test server built during `dotnet build`, and OpenSSH tests launch a real `sshd`.
- OpenSSH tests require loopback networking, local authentication, and PTY support. Some log in as the current OS user, so that account must be a valid local login.

On macOS, the OpenSSH-dependent tests require the sandbox-disabled fixture from `mise run install-openssh`. Without `.tools/openssh`, those tests fail with an error instructing you to run that task.

OpenSSH lookup order:

1. `SURFUS_TEST_SSHD`, an absolute path to an executable `sshd`. Its directory or `PATH` must also provide executable `ssh-keygen`, `ssh-agent`, and `ssh-add`.
2. `.tools/openssh/bin` when the directory exists. It must contain executable `sshd`, `ssh`, `ssh-keygen`, `ssh-agent`, and `ssh-add`, and the OpenSSH 10.5 `libexec/sshd-auth` and `libexec/sshd-session` helpers must be executable; an incomplete directory fails with a rebuild message. This is required on macOS when `SURFUS_TEST_SSHD` is not set.
3. On non-macOS platforms, all runtime tools (`sshd`, `ssh-keygen`, `ssh-agent`, `ssh-add`) in one `PATH` directory, or `sshd` on `PATH` or `/usr/sbin/sshd` with the client tools on `PATH`. Mise-managed OpenSSH is used only when exposed on `PATH`.

## Benchmarks

The throughput benchmarks use the Go test server; this builds it and runs BenchmarkDotNet:

```sh
(cd Surfus.Shell.Tests/testserver && mise exec -- go build -o testserver .)
dotnet run --project Surfus.Shell.Benchmarks -c Release -- --filter "*Throughput*" --job short --exporters json
```

The benchmark runner pins the test server's announced host key in a temporary `known_hosts` file and exits non-zero unless every executed benchmark produces a numeric measurement. CI runs this benchmark on pushes to `master` and `main`, requires all three throughput benchmarks, then uploads `BenchmarkDotNet.Artifacts/` as a build artifact.

## Packaging

Build the NuGet packages with:

```sh
dotnet pack Surfus.Shell -c Release
dotnet pack Surfus.Shell.Network -c Release
dotnet pack Surfus.Shell.Yang -c Release
```

Verify release packaging with `bash scripts/verify-release-packages.sh`. It restores Core and Network from a clean staging feed into a consumer that compiles the quick start and checks that default and `--artifacts-path` YANG packs include the generator built by the invocation. Publishing `Surfus.Shell.Network` requires NuGet trusted-publisher authorization for that package ID in addition to the existing packages; that policy is configured outside this repository.

Emit the YANG source generator output for inspection with:

```sh
dotnet build -t:Rebuild -p:EmitCompilerGeneratedFiles=true -p:CompilerGeneratedFilesOutputPath=/tmp/yang-generated
```

The packages include their readme files. CI workflows live in `.github/workflows`: `ci.yml` builds, tests, and collects coverage on pull requests and pushes, while `publish.yml` packs and publishes tagged releases.
