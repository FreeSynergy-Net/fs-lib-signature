# Changelog

Version = tag (ADR 0064, number scheme 0.N.x: appending = x, a break = N). No tag is set by the work branch.

## 0.1.0

### English

- First version, in the registry `freesynergy`. Moved out of `fs-packages` @ 561ebfb4 (`crates/fs-packages-pgp` byte-identical in the first commit; `SignatureOutcome`, `SignatureVerifier`, `TRUSTED_FINGERPRINT`, `SignaturePolicy` from `fs-packages-core`).
- `SignaturePolicy::admit` and `VerifiedPackage` stay in `fs-packages` (they need `Package`).
- `publish = ["freesynergy"]`, licence files in the package folder, no `Cargo.lock` (library), CI pins fs-release ec349bdb.
- Written with the help of Claude (Anthropic).

### Deutsch

- Erste Fassung, in der Registry `freesynergy`. Aus `fs-packages` @ 561ebfb4 herausgelöst (`crates/fs-packages-pgp` im ersten Commit byte-gleich; `SignatureOutcome`, `SignatureVerifier`, `TRUSTED_FINGERPRINT`, `SignaturePolicy` aus `fs-packages-core`). `SignaturePolicy::admit` und `VerifiedPackage` bleiben in `fs-packages` (brauchen `Package`). Kein `Cargo.lock`; CI-Pins auf fs-release ec349bdb. Geschrieben mit Hilfe von Claude (Anthropic).
