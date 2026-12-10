# Changelog

Releases up to 0.8.0 are recorded in the comments above `version` in [Cargo.toml](Cargo.toml).

## Unreleased

### Fixed

- postcard is now taken with `default-features = false` (keeping `alloc`), so ikigai-module no
  longer turns on postcard's default `heapless-cas` feature. Consumers stop pulling in heapless
  0.7.17 (nine RustSec advisories) and, on targets without native compare-and-swap,
  atomic-polyfill (RUSTSEC-2023-0089, unmaintained). No public API change, and the module wire
  is unchanged: the feature only adds heapless types to postcard, not encoding (ledger #4910).
