# Architecture

## Data flow

`src/main.rs` reads terminal passphrases and dispatches encrypt/decrypt. `src/vault.rs` derives a key with Argon2id and uses XChaCha20-Poly1305 over the input and authenticated header. It authenticates before writing and refuses existing output. See [DESIGN.md](DESIGN.md) for precise format.

## Runtime and trust boundaries

Install stable Rust with Cargo, rustfmt and Clippy; use the checked-in lockfile.

Experimental, not independently audited. Do not use for real secrets. Offline password guessing, malware, weak passphrases, OS-level compromise and residual copies remain risks. The CLI leaves original data intact; use disposable files in a private directory. Sensitive buffers are best-effort zeroized.

## Verification

Use a disposable file and a new output path. `cargo test --locked` covers round trips, authentication and output behavior. Changing the header or KDF parameters requires format/version review.

See [technical guide](docs/technical-guide.md) and [security policy](SECURITY.md).

## Studio workspace (development preview)

Use the unchanged Rust engine for encrypt/decrypt/verify; inventory ciphertext format and fingerprints, authenticate a batch and create a verified no-overwrite ciphertext backup.

The UI in studio_ui.py consumes Operation/Field/Report contracts in studio_common.py. Module-specific analysis is in studio_core.py; desktop.py preserves the original engine and classic view. Workers return structured results, without executing shell commands.
