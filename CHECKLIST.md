# Open work – fs-lib-signature

Open items for this repo. Done = tick the line in the same commit that does the work.

- [ ] 21.12. Purpose notation belongs in the signature library · The purpose check (notation) lives in the signing crate; it should move into the signature library; card in checklist
- [ ] 21.12. Raw library debug text in signature refusal messages · refusal reasons are appended as the library's debug text, not translated, and shown in engine, command line and server messages
- [ ] 21.12. Library fs-lib-signature (I-2a): PGP code moved out, used by fs-blueprint · Landed locally, repository created, branches pushed; open: CI at head, admin click for default branch, fast-forward and tag; catalog pull request #9 waits for tag v0.1.0 (started)
- [ ] 21.12. Library fs-lib-signature: tests for the subkey path and verify_bindings missing (mutants survive) · Check logic does not check expiry, subkey revocation or signing time; assess before V1
