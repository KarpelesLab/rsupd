# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.7](https://github.com/KarpelesLab/rsupd/compare/v0.3.6...v0.3.7) - 2026-12-09

### Other

- document rollback on a failed restart and the skipped build
- roll back when the restart fails, and skip that build
- keep the previous binary until the update is committed or rolled back
- restart hook so programs can take part in the restart
- add an unsigned GitHub Releases mode behind the `github` feature

## [0.3.6](https://github.com/KarpelesLab/rsupd/compare/v0.3.5...v0.3.6) - 2026-10-24

### Other

- update bottlers 0.1.5, purecrypto 0.10, compcol 0.7, rsurl 0.1.21, klbfw 0.1.8

## [0.3.5](https://github.com/KarpelesLab/rsupd/compare/v0.3.4...v0.3.5) - 2026-09-23

### Other

- *(fullrust)* skip doctests, the image has no rustdoc
- *(fullrust)* skip the ecosystem patch so --locked holds
- support the libc-free fullrust target in the updater lib

## [0.3.4](https://github.com/KarpelesLab/rsupd/compare/v0.3.3...v0.3.4) - 2026-09-20

### Other

- update base64 to 0.23 and refresh the lockfile

## [0.3.3](https://github.com/KarpelesLab/rsupd/compare/v0.3.2...v0.3.3) - 2026-09-20

### Other

- update bottlers 0.1.4, purecrypto 0.9, rsurl 0.1.15, klbfw 0.1.5

## [0.3.2](https://github.com/KarpelesLab/rsupd/compare/v0.3.1...v0.3.2) - 2026-07-01

### Other

- capture the git branch at build time as the release channel
- fold non-default channel into the version as a pre-release tag
- clarify the fingerprint is the producer's, embedded into the consumer

## [0.3.1](https://github.com/KarpelesLab/rsupd/compare/v0.3.0...v0.3.1) - 2026-06-30

### Other

- Drop .fpr files: embed the fingerprint as hex in source
- easier consumer setup — default transport + Getting Started

### Security

- resolve external tools via PATH + zeroize key material

## [0.3.0](https://github.com/KarpelesLab/rsupd/compare/v0.2.0...v0.3.0) - 2026-06-30

### Other

- rename `cli` feature to `_cli` so semver-checks ignores the producer API
- integration fixups for security fixes
- Harden CI input handling in rsupd binary
- Harden manifest and config against untrusted input
- create sidecar with create_new to stop symlink/perm attacks
- render the mental model as a mermaid diagram
- clarify rsupd is the (free) file host; note the cli feature
- Shrink the library API to the updater; gate the producer behind `cli`
- rewrite README around the security/trust model
- enable full release pipeline for rsupd itself
- full CI (--setup-ci --full) + RSUPD_IDENTITY env identity
- full doctor — verify build.rs + CI, point to fix flags
- ship one universal binary (darwin_universal), not two
- make the binary aware of its build identity (git date/hash)
- setup-ci (github): fat macOS binary + more targets
- add --setup-ci to scaffold the CI build config
- publish --ci: support GitLab as well as GitHub
- build rsupd for linux, macOS & windows
- add --ci to source binaries from a GitHub Actions run
- Pin the update origin: HttpTransport host is fixed, not configurable

## [0.2.0](https://github.com/KarpelesLab/rsupd/compare/v0.1.0...v0.2.0) - 2026-06-30

### Other

- Add `rsupd version` and `rsupd update` (self-update over HTTP)
- add -v/--verbose to trace REST requests
- surface request id and token on upload errors
- fix endpoint to Cloud/Rust:upload, drop API env vars
- Add `rsupd publish`: build, confirm, then upload via klbfw
- Default channel to the git branch name (fallback "master")
