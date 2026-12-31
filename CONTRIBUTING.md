# Contributing

1. Read [README](README.md), [architecture](docs/ARCHITECTURE.md) and [security policy](SECURITY.md).
2. Discuss substantial changes before implementation. For a bug, include expected and actual behavior and a sanitized reproduction.
3. Create a focused branch from the default branch. Keep changes and tests in the same PR where practical; do not split changes solely to inflate contribution counts.
4. Install stable Rust with Cargo, rustfmt and Clippy; use the checked-in lockfile.

Run from the repository root:

```sh
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

Use a disposable file and a new output path. `cargo test --locked` covers round trips, authentication and output behavior. Changing the header or KDF parameters requires format/version review.

5. In your PR describe scope, test evidence, known limitations and any AI assistance. Never commit secrets, private data or unauthorized third-party material. Keep the existing license and credits intact; if licensing is unclear, discuss before submitting copied material.
6. Wait for CI and review. A passing run is not an independent security audit.
