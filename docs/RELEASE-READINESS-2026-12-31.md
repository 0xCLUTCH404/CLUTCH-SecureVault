# Release validation — 31 December 2026

Scope: Windows x64 release `desktop-preview-2026-12-30`. Source CI revision `b057c24513dffc39ca5ecef1ba972c2f1230e9dd`.

## Observed results

- Downloaded the published executable and SHA256SUMS.txt; SHA-256 matched: `4a166d0d9722c2b6e954c51d662f170c3811efbd5ab8f7d509a076957da7e8b7`.
- Extracted the included Rust backend from that exact PyInstaller package and tested only disposable synthetic data.
- Encrypted the same binary data twice: distinct salts and nonces.
- Independently derived the key with Python cryptography's Argon2id and independently decrypted/authenticated the vault with PyNaCl XChaCha20-Poly1305. Recovered bytes matched exactly.
- The released backend verified and restored the vault; the original remained unchanged. Modified ciphertext/tag and incorrect passphrase were rejected; a pre-existing destination remained unchanged.
- [Rust CI](https://github.com/0xCLUTCH404/CLUTCH-SecureVault/actions/runs/52914012376) passed on Ubuntu and Windows, including fmt, locked tests, Clippy, dependency audit and recovery integration.
- A fresh local Rust rebuild was not possible on this workstation because the MSVC linker was unavailable. The released backend check is separate from a new source build.

## Reproduce

Use a trusted, checksum-verified backend (either built from source or extracted from the corresponding release). Install Python cryptography with Argon2id support and PyNaCl into an isolated environment, then run:

```sh
python scripts/check-release-interoperability.py path/to/clutch-securevault
```

The optional script handles only its own synthetic input and temporary output. It does not read user vaults, expose passphrases through command-line arguments or require network access.

## Remaining release gates

- Independent cryptographic/security review by a qualified reviewer.
- Repeat on a clean Windows workstation, including manual GUI acceptance and recovery from actual backup copies using disposable data.
- Verify filesystem assumptions and memory/credential handling on supported platforms, and keep dependency audit current.

This is reproducible interoperability evidence, not an independent security audit. Continue using disposable data only; the SHA-256 is integrity evidence, not publisher authentication.