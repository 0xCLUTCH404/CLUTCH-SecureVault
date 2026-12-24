# CLUTCH-SecureVault

## English

An experimental tool written in Rust that encrypts a local file with a passphrase. When you decrypt the file, the tool checks whether it has been altered before writing the result.

## Français

Un outil expérimental écrit en Rust qui chiffre un fichier local avec une phrase secrète. Au déchiffrement, il vérifie que le fichier n’a pas été modifié avant d’écrire le résultat.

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

— **CLUTCH0x**
