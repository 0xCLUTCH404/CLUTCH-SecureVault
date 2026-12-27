# CLUTCH-SecureVault

## Windows desktop preview

Use disposable files only. Build the unchanged cryptographic engine with `cargo build --release --locked` and double-click `Launch-Windows.cmd` (Python 3.10+ and Tk required). The desktop interface sends the passphrase to the bundled executable over stdin, never through command arguments or environment variables. The new `--passphrase-stdin` mode expects one LF-terminated UTF-8 passphrase (two matching lines for encryption), up to 4096 bytes each. Do not put real passphrases in shell commands or scripts. Python/Tk cannot guarantee all copies of a passphrase are wiped from memory. Independent review remains required.

`Build-Windows.cmd` packages the Python UI and Rust backend into a Windows executable. Check [Windows Actions](https://github.com/0xCLUTCH404/CLUTCH-SecureVault/actions/workflows/desktop-windows.yml) for build status and artifacts.

### 🇬🇧 English · From a file to a vault and back

**Original file → passphrase → encrypted file → verified decryption**

SecureVault checks that the encrypted data is intact before writing the recovered file. Start with a disposable test file.

### 🇫🇷 French · Un essai avec un fichier de test

Chiffre un fichier avec une phrase secrète, puis récupère-le dans un autre fichier. Essaie ensuite une phrase incorrecte pour observer le refus du déchiffrement.

> Version expérimentale. Utilise des fichiers de test en attendant une revue indépendante.

## Usage

```sh
cargo run --locked -- encrypt document.txt document.vault
cargo run --locked -- decrypt document.vault recovered.txt
```

Run these commands in an interactive terminal. Encryption prompts twice for the
passphrase and both commands leave the source file in place. The destination
must be a new path in an existing directory you control. The CLI checks for an
occupied destination, an invalid parent directory, or a missing, non-regular
or oversized source before the passphrase prompt. Decryption also rejects
truncated files, incorrect format magic and unsupported format versions before
asking for a passphrase; it still authenticates the entire vault before writing
any plaintext. The plaintext limit is 64 MiB. Keep a backup and use a strong, unique passphrase.

## Development

```sh
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

This is a development preview. Independent review is required before storing
real secrets. See [DESIGN.md](DESIGN.md) for the file format and threat model.

— **CLUTCH0x**

## Documentation and contributing

- [Architecture](ARCHITECTURE.md) · [Technical guide](docs/technical-guide.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)
- [CI runs](https://github.com/0xCLUTCH404/CLUTCH-SecureVault/actions)


## Windows Desktop Preview

![CLUTCH-SecureVault Windows interface](docs/screenshots/CLUTCH-SecureVault.webp)

*Preview with CLUTCH logo added to the original screenshot; updated runtime capture pending.*
