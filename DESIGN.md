# SecureVault design (proposed, not implemented)

## Scope
Local single-file encryption. Protect confidentiality and integrity of a closed vault against offline access. Does not protect against malware, a compromised OS, weak passwords or an unlocked session.

## Format
Use audited Rust libraries for Argon2id password derivation and XChaCha20-Poly1305 authenticated encryption. Generate a fresh random salt and nonce per encryption using the OS CSPRNG. Authenticate the versioned header as associated data. Bound KDF parameters and input sizes before allocation. Reject unknown versions and authentication failures. Never overwrite an existing destination; avoid writing unauthenticated plaintext. Read passwords without echo, never from command-line arguments. Avoid logging secrets.

## Acceptance criteria
- Round-trip empty, binary and ordinary files.
- Wrong password, modified header, ciphertext and truncated inputs fail without plaintext output.
- Repeated encryption produces different ciphertext.
- Existing output files remain untouched.
- Dependency audit and independent review before real secret storage.

This document is a proposal, not a security guarantee. The current executable does not encrypt anything.
