# CLUTCH-SecureVault

SecureVault encrypts a single local file with a passphrase. It uses Argon2id for
key derivation and XChaCha20-Poly1305 for authenticated encryption.

## Usage

```sh
cargo run --locked -- encrypt document.txt document.vault
cargo run --locked -- decrypt document.vault recovered.txt
```

Run these commands in an interactive terminal. Encryption prompts twice for the
passphrase and both commands leave the source file in place. The destination
must be a new path in an existing directory you control. The plaintext limit is
64 MiB. Keep a backup and use a strong, unique passphrase.

## Development

```sh
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

This is a development preview. Independent review is required before storing
real secrets. See [DESIGN.md](DESIGN.md) for the file format and threat model.
