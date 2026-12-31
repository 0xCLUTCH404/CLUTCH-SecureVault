# SecureVault design

## Scope
Local single-file encryption. Protect confidentiality and integrity of a closed vault against offline access. Does not protect against malware, a compromised OS, weak passwords or an unlocked session.

## Format
V1 uses a 49-byte header followed by the ciphertext and a 16-byte
authentication tag. The header consists of the eight ASCII bytes `CLUTCHSV`,
one version byte with value 1, a 16-byte salt, and a 24-byte nonce, in that
order. The operating system generates a fresh salt and nonce for each
encryption. XChaCha20-Poly1305 authenticates the entire header as associated
data. The plaintext may be empty and is capped at 64 MiB.

V1 fixes Argon2id version 0x13 at 65,536 KiB of memory, three passes, four
lanes, and a 32-byte output. These parameters follow the
[RFC 9106 memory-constrained recommendation](https://www.rfc-editor.org/rfc/rfc9106.html#section-4).
Passphrases are encoded as UTF-8. Changing the parameters requires a new
format version. Unknown versions fail before key derivation.

The CLI reads passphrases from the terminal with echo disabled. The desktop
client uses a separate LF-terminated UTF-8 passphrase protocol over stdin,
limited to 4096 bytes per line; it never includes passphrases in arguments.
Encryption requires a second matching line. Decryption
authenticates the ciphertext before creating the output. The CLI writes to a
temporary file in the destination directory and publishes it only when the
write succeeds and the destination is absent. Use a directory with access
permissions you control. An abrupt termination can leave a temporary file.
Sensitive buffers use best-effort zeroization. The CLI does not erase the
source file or copies maintained by the operating system.

## Acceptance criteria
- Round-trip empty, binary and ordinary files.
- Wrong password, modified header, ciphertext and truncated inputs fail without plaintext output.
- Repeated encryption produces different ciphertext.
- Existing output files remain untouched.
- Desktop stdin protocol handles Unicode and exact byte limits, rejects invalid UTF-8,
  incomplete lines, mismatched confirmation and incorrect passphrases without output.
- Dependency audit and independent review before real secret storage.

The application is a development preview pending independent review.
