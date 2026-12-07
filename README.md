# FreeSynergy Signature: check OpenPGP signatures behind a small trait

`fs-lib-signature` checks a detached OpenPGP signature against trusted keys (standard: OpenPGP, RFC 9580 and RFC 4880) and ships the FreeSynergy release key. Patterns: Strategy (`SignatureVerifier`), Adapter (`PgpVerifier`, the crate `pgp` unchanged behind it), Specification (`SignaturePolicy`: only trusted fingerprints count).
Use: `PgpVerifier::builtin().verify(data, Some(sig))`, then `SignaturePolicy::default().is_satisfied_by(&outcome)`; `version = "0.2"` with `registry = "freesynergy"`. It does not sign (a separate step) and has no FreeSynergy dependency.
Origin: moved out of `fs-packages` (`fs-packages-pgp` and the signature part of `fs-packages-core`, own code, commit 561ebfb4).
Licence: MIT OR Apache-2.0. Claude (Anthropic) helped write this code; the work is checked by tests and by an independent review.
Part of [FreeSynergy](https://github.com/FreeSynergy-Net/fs-documentation), a family of programs that are free for everyone and keep your data yours.
