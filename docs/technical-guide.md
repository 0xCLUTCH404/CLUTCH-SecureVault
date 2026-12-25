# Technical guide

## Prerequisites

Install stable Rust with Cargo, rustfmt and Clippy; use the checked-in lockfile.

## Reproducible example

```sh
cargo run --locked -- encrypt demo.txt demo.vault
cargo run --locked -- decrypt demo.vault recovered.txt
```

Use a disposable file and a new output path. `cargo test --locked` covers round trips, authentication and output behavior. Changing the header or KDF parameters requires format/version review.

## Validation and CI

```sh
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

CI checks formatting, tests and Clippy on Linux and Windows; the separate dependency job runs cargo-audit against the lockfile. Passing checks do not replace independent cryptographic review.

## Operational limitations

Experimental, not independently audited. Do not use for real secrets. Offline password guessing, malware, weak passphrases, OS-level compromise and residual copies remain risks. The CLI leaves original data intact; use disposable files in a private directory. Sensitive buffers are best-effort zeroized.

See [architecture](../ARCHITECTURE.md), [security](../SECURITY.md) and [contribution workflow](../CONTRIBUTING.md).
