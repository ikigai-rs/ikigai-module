# Changelog

Releases up to 0.8.0 are recorded in the comments above `version` in [Cargo.toml](Cargo.toml).

## Unreleased

## 0.8.2

### Added

- `ModuleTransport::invoke_with_limits` receives the caller's remaining time, allowing a
  transport to enforce the end time. `ModuleSpace` refuses elapsed deadlines and deadlines
  without an operational clock before dispatch. Existing transports use a compatible default
  that does not enforce the limit; the module wire is unchanged (ledger #5735).

## 0.8.1

### Fixed

- postcard is now taken with `default-features = false` (keeping `alloc`), so ikigai-module no
  longer turns on postcard's default `heapless-cas` feature. Consumers stop pulling in heapless
  0.7.17 (nine RustSec advisories) and, on targets without native compare-and-swap,
  atomic-polyfill (RUSTSEC-2023-0089, unmaintained). No public API change, and the module wire
  is unchanged: the feature only adds heapless types to postcard, not encoding (ledger #4910).
