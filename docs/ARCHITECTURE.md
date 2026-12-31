# Architecture

## Data flow

`src/main.rs` reads terminal passphrases and dispatches encrypt/decrypt. `src/vault.rs` derives a key with Argon2id and uses XChaCha20-Poly1305 over the input and authenticated header. It authenticates before writing and refuses existing output. See [DESIGN.md](DESIGN.md) for precise format.

## Runtime and trust boundaries

Install stable Rust with Cargo, rustfmt and Clippy; use the checked-in lockfile.

Experimental, not independently audited. Do not use for real secrets. Offline password guessing, malware, weak passphrases, OS-level compromise and residual copies remain risks. The CLI leaves original data intact; use disposable files in a private directory. Sensitive buffers are best-effort zeroized.

## Verification

Use a disposable file and a new output path. `cargo test --locked` covers round trips, authentication and output behavior. Changing the header or KDF parameters requires format/version review.

See [technical guide](technical-guide.md) and [security policy](../SECURITY.md).

## Studio workspace (development preview)

Use the unchanged Rust engine for encrypt/decrypt/verify; inventory ciphertext format and fingerprints, authenticate a batch and create a verified no-overwrite ciphertext backup.

The UI in src/studio_ui.py consumes Operation/Field/Report contracts in studio_common.py. Module-specific analysis is in src/studio_core.py; src/desktop.py preserves the original engine and classic view. Workers return structured results, without executing shell commands.

## Recovery verification boundary

`src/vault_files.py` owns stable bounded ciphertext capture, SHA-256, staging and exclusive publication. `src/recovery.py` validates the portable baseline schema and maps expected names to enumerated direct directory entries; it never constructs paths from manifest names. The Rust executable remains the sole production password-authentication and encryption authority. Every expected file is authenticated from a private captured copy. Report matching and authenticating are independent signals. No storage format or KDF parameters change. See [operator guide](STUDIO.md) for limits and residual filesystem and baseline trust assumptions.
