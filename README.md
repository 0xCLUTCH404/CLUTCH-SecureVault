# CLUTCH-SecureVault

## Current release — 30 December 2026 · Studio preview

**Windows x64 (desktop and laptop):** [Download CLUTCH-SecureVault.exe](https://github.com/0xCLUTCH404/CLUTCH-SecureVault/releases/download/desktop-preview-2027-01-01/CLUTCH-SecureVault.exe) · [SHA256SUMS.txt](https://github.com/0xCLUTCH404/CLUTCH-SecureVault/releases/download/desktop-preview-2027-01-01/SHA256SUMS.txt) · [Release details](https://github.com/0xCLUTCH404/CLUTCH-SecureVault/releases/tag/desktop-preview-2027-01-01). Verify the checksum before running. The portable executable is unsigned; source files are for developers. Use disposable data only; independent cryptographic review remains pending.

## CLUTCH Studio — development preview

**Encrypted file operations workspace.** Use the unchanged Rust engine for encrypt/decrypt/verify; inventory ciphertext format and fingerprints, authenticate a batch, create a verified no-overwrite ciphertext backup, and use authenticated recovery baselines to check backup readiness.

Build the Rust backend, create a disposable text file, encrypt with a unique test passphrase, verify, then use encrypted backup in a separate trusted directory.

**Recovery workflow:** create an authenticated recovery baseline from a selected set of vaults (one passphrase), export its JSON reference, then compare a dedicated backup folder against it. Results distinguish missing, modified, unexpected, ambiguous and unreadable files from password authentication failures. A matching SHA-256 plus successful authentication is not a plaintext restore test; verify real restores separately using disposable data.

See [Studio operator guide](docs/STUDIO.md) for workflow, limitations and verification. This is an experimental local workspace, not a production security product.
For development, launch the current Studio workspace with `python src/desktop.py`. The command-line interface remains supported.

## Windows desktop preview

Use disposable files only. Build the unchanged cryptographic engine with `cargo build --release --locked` and double-click `scripts/Launch-Windows.cmd` (Python 3.10+ and Tk required). The desktop interface sends the passphrase to the bundled executable over stdin, never through command arguments or environment variables. The new `--passphrase-stdin` mode expects one LF-terminated UTF-8 passphrase (two matching lines for encryption), up to 4096 bytes each. Do not put real passphrases in shell commands or scripts. Python/Tk cannot guarantee all copies of a passphrase are wiped from memory. Independent review remains required.

`scripts/Build-Windows.cmd` packages the Python UI and Rust backend into a Windows executable. Check [Windows Actions](https://github.com/0xCLUTCH404/CLUTCH-SecureVault/actions/workflows/desktop-windows.yml) for build status and artifacts.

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
cargo run --locked -- verify document.vault
```

Run these commands in an interactive terminal. Encryption prompts twice for the
passphrase and all commands leave the source file in place. The verify command (also available in the desktop UI) authenticates the complete vault using the passphrase without writing plaintext or requiring a destination. Plaintext is temporarily handled in a zeroized process buffer; verification does not imply a security audit. The destination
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
real secrets. See [DESIGN.md](docs/DESIGN.md) for the file format and threat model.

— **CLUTCH0x**

## Documentation and contributing

- [Architecture](docs/ARCHITECTURE.md) · [Technical guide](docs/technical-guide.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)
- [CI runs](https://github.com/0xCLUTCH404/CLUTCH-SecureVault/actions)


