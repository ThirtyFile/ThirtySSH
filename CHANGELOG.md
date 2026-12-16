# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project aims to
follow [Semantic Versioning](https://semver.org/) once it reaches 1.0.

## [Unreleased]

## [0.3.0] - 2026-12-16

### Changed
- `ssh-key` 0.7.0 (was 0.7.0-rc.12) and `ssh-encoding` 0.4 (was 0.3). Their
  types are part of the public API through `thirtyssh::keys`, so code that also
  depends on them must move to the same releases. `Mpint::from_positive_bytes`
  and `as_positive_bytes` became `from_bytes` and `as_bytes`, and `Decode`
  reads from a `Decoder`.
- New encrypted OpenSSH private keys use 32 bcrypt rounds, the new default of
  `ssh-key` (was 16).
- The Windows crates are at 0.101.

### Fixed
- The initialization vector of an encrypted legacy PEM key must consist of hex
  digits. A plus sign in it was accepted before.

### Security
- Require `p521` 0.14.1, which fixes RUSTSEC-2026-0662. ThirtySSH signs
  messages with SHA-512 and never signs a longer prehash, so keys used with it
  do not need to be replaced.
- Update `curve25519-dalek`, `serde_json` and other locked dependencies with
  advisories or yanked versions.

## [0.2.0] - 2026-11-23

### Changed
- `ssh-key` 0.7.0-rc.12 (was rc.11). Its types are part of the public API
  through `thirtyssh::keys`, so code that also depends on `ssh-key` must move
  to the same release.
- The benchmark-only `_bench` feature uses `criterion` 0.8.

### Removed
- The `nix` development dependency. The PTY example sets non-blocking mode
  with `libc`, which the crate already uses on Unix.

## [0.1.0] - 2026-11-23

### Added
- Initial public version of the `thirtyssh`, `thirtyssh-secretbuf` and
  `thirtyssh-pageant` crates. See the README for the feature list.
