# CLUTCH Studio — Encrypted file operations workspace

## Workflow

Use the unchanged Rust engine for encrypt/decrypt/verify; inventory ciphertext format and fingerprints, authenticate a batch, create a verified no-overwrite ciphertext backup and check recovery readiness.

Build the Rust backend, create a disposable text file, encrypt with a unique test passphrase, verify, then use encrypted backup in a separate trusted directory.

The analysis workspace runs in a worker thread. Search or sort the result table, navigate its pages, select an evidence row and review the chart/graph and explanatory notes. JSON exports use the versioned clutch-report/v1 schema; CSV exports contain result rows. The printable HTML report includes metrics, explanatory notes, metadata and up to 2,000 available evidence rows and relationships; the limits are shown explicitly. Open the HTML locally in a browser and use Print to save PDF. The presentation contains no scripts or external resources; sensitive text remains sensitive. Export destinations must not exist. Review outputs before sharing.

## Recovery baseline and readiness

1. Select **Recovery baseline**, choose up to 25 uniquely named encrypted v1 files that share the passphrase, and run. Every file must authenticate; a failure produces no baseline. Use **Export JSON** to save the reference in a separate trusted location.
2. Use **Verified encrypted backup** to copy each vault to a dedicated backup folder without overwriting existing files. Preserve the baseline filenames exactly.
3. Select **Recovery readiness**, choose the baseline JSON and backup folder, and enter the passphrase. The tool checks original byte lengths and SHA-256 digests, independently authenticates each captured ciphertext with the Rust backend, and marks missing, modified, ambiguous, name-mismatched, unreadable and unexpected items. Unexpected entries are listed without opening them. The directory is nonrecursive and limited to 200 direct entries.
4. A pass requires every expected vault to match and authenticate, no unexpected entries and no observed change to directory names during the check. Each vault is captured separately: this is not an atomic multi-file snapshot. It also does not test plaintext recovery. Test a restore into a new disposable file separately.
5. Export the readiness results as Studio JSON and import them into CLUTCH Suite as SecureVault evidence, or compare the reports in Workbench using the file column as the key. Baseline and report metadata contain filenames and ciphertext hashes, not passphrases or plaintext. The baseline is unsigned and must be obtained from a trusted source; the reported baseline SHA-256 is byte identity only.

Authentication and backups now use a bounded, private temporary ciphertext capture, with regular-file, observable identity and size checks. The captured file is checked again after the engine returns. A backup is hard-linked exclusively into a new path only after authentication. Temporary captures are removed on normal cleanup, not guaranteed erased after crashes; use trusted source, temporary and destination directories with sufficient free disk space (up to 64 MiB + 65 bytes per active capture).

## Boundaries

Existing file-format and 64 MiB bounds remain. Backups need hard-link support for no-overwrite publication. No key manager, hardware security, streaming, or independent audit; disposable data only.

Use only permitted data and trusted local directories. The desktop preview requires a successful platform build and further user acceptance testing.

## Verification

Run `python -m unittest discover -v` after installing the supported Python/Tk runtime. Build the Rust engine with `cargo build --release --locked` first and run `cargo test --locked`. The real-engine recovery integration is executed on Linux CI and in the Windows desktop workflow after the locked release build.
