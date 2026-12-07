# Changelog

Version = tag (ADR 0064, number scheme 0.N.x: appending = x, a break = N). No tag is set by the work branch.

## 0.2.0

Breaking: `SignatureOutcome` is `#[non_exhaustive]`, `UnknownKey` now carries the issuer, `Refused` is new.

### English

- Fix (finding B3 of the trust-objects review): a signature no longer counts just because the primary key or any subkey verifies it. It counts only if all rules hold: (1) binary-mode document signature; (2) the key that verified may sign data (key flags "sign" from its newest valid self-signature; a subkey also needs its valid back signature; no key flags = refused); (3) the subkey is not revoked, whenever it was revoked; (4) valid at the time of signing: key and subkey created at or before the signature, not expired then, signature not more than 24 h after `now`, own signature expiry not past; (5) no MD5, SHA-1, RIPEMD-160, RSA below 2048 bits, DSA or ElGamal; (6) the outcome says why.
- New `SignatureOutcome::Refused { fingerprint, reason }` with `Refusal` (`NotASigningKey`, `Revoked`, `KeyExpired`, `SignatureExpired`, `WeakAlgorithm`, `WrongSignatureType`, `BadTime`), and `SignatureOutcome::UnknownKey { issuer }` for a signature that names a key not in the set. `SignaturePolicy::is_satisfied_by` stays true only for a valid signature of a trusted key.
- New `PgpVerifier::verify_at(data, signature, now)`; `verify` calls it with the system clock.
- The rules are small objects behind two traits in a private module (`rules/`), one file each.
- Written with the help of Claude (Anthropic).

### Deutsch

- Korrektur (Befund B3 der Trust-Objects-Pruefung): Eine Signatur zaehlt nicht mehr, nur weil der Hauptschluessel oder irgendein Unterschluessel sie bestaetigt. Sie zaehlt nur, wenn alle Regeln erfuellt sind: (1) Dokumentsignatur im Binaermodus; (2) der bestaetigende Schluessel darf Daten signieren (Key-Flag "sign" aus seiner neuesten gueltigen Selbstsignatur; ein Unterschluessel braucht zusaetzlich die gueltige Rueckbindung; keine Key-Flags = abgelehnt); (3) der Unterschluessel ist nicht widerrufen, egal wann; (4) gueltig zur Zeit des Signierens: Schluessel und Unterschluessel zu dem Zeitpunkt vorhanden und nicht abgelaufen, Signatur hoechstens 24 h nach `now`, eigener Ablauf nicht vorbei; (5) kein MD5, SHA-1, RIPEMD-160, RSA unter 2048 Bit, DSA oder ElGamal; (6) das Ergebnis nennt den Grund.
- Neu `SignatureOutcome::Refused { fingerprint, reason }` mit `Refusal`, und `SignatureOutcome::UnknownKey { issuer }`. `PgpVerifier::verify_at(data, signature, now)` neu; `verify` ruft es mit der Systemuhr auf.

## 0.1.0

### English

- First version, in the registry `freesynergy`. Moved out of `fs-packages` @ 561ebfb4 (`crates/fs-packages-pgp` byte-identical in the first commit; `SignatureOutcome`, `SignatureVerifier`, `TRUSTED_FINGERPRINT`, `SignaturePolicy` from `fs-packages-core`).
- `SignaturePolicy::admit` and `VerifiedPackage` stay in `fs-packages` (they need `Package`).
- `publish = ["freesynergy"]`, licence files in the package folder, no `Cargo.lock` (library), CI pins fs-release ec349bdb.
- Written with the help of Claude (Anthropic).

### Deutsch

- Erste Fassung, in der Registry `freesynergy`. Aus `fs-packages` @ 561ebfb4 herausgelöst (`crates/fs-packages-pgp` im ersten Commit byte-gleich; `SignatureOutcome`, `SignatureVerifier`, `TRUSTED_FINGERPRINT`, `SignaturePolicy` aus `fs-packages-core`). `SignaturePolicy::admit` und `VerifiedPackage` bleiben in `fs-packages` (brauchen `Package`). Kein `Cargo.lock`; CI-Pins auf fs-release ec349bdb. Geschrieben mit Hilfe von Claude (Anthropic).
