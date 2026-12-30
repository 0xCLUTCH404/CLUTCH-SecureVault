# Changelog

## Unreleased — Studio development preview

- Use the unchanged Rust engine for encrypt/decrypt/verify; inventory ciphertext format and fingerprints, authenticate a batch and create a verified no-overwrite ciphertext backup.
- Added regression checks and an operator guide.
- Added a self-contained printable HTML report export with explicit display limits and escaped evidence.

## Unreleased

- Cover authenticated rejection of trailing bytes and exact plaintext/vault size limits with regression tests.

- Document the current architecture, contribution workflow, security boundaries and verification procedure.
- Strengthen automated validation and track dependency updates.

## Existing functionality (baseline, no new release)

- Version 1 authenticated single-file format, Argon2id and XChaCha20-Poly1305; development preview.

This records the current development baseline rather than inventing release dates or tags.
