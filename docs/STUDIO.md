# CLUTCH Studio — Encrypted file operations workspace

## Workflow

Use the unchanged Rust engine for encrypt/decrypt/verify; inventory ciphertext format and fingerprints, authenticate a batch and create a verified no-overwrite ciphertext backup.

Build the Rust backend, create a disposable text file, encrypt with a unique test passphrase, verify, then use encrypted backup in a separate trusted directory.

The analysis workspace runs in a worker thread. Search or sort the result table, navigate its pages, select an evidence row and review the chart/graph and explanatory notes. JSON exports use the versioned clutch-report/v1 schema; CSV exports contain result rows. The printable HTML report includes metrics, explanatory notes, metadata and up to 2,000 available evidence rows and relationships; the limits are shown explicitly. Open the HTML locally in a browser and use Print to save PDF. The presentation contains no scripts or external resources; sensitive text remains sensitive. Export destinations must not exist. Review outputs before sharing.

## Boundaries

Existing file-format and 64 MiB bounds remain. Backups need hard-link support for no-overwrite publication. No key manager, hardware security, streaming, or independent audit; disposable data only.

Use only permitted data and trusted local directories. The desktop preview requires a successful platform build and further user acceptance testing.

## Verification

Run `python -m unittest discover -v` after installing the supported Python/Tk runtime. Build the Rust engine with `cargo build --release --locked` first and run `cargo test --locked`.
