# Security policy

## Scope and support

This repository is a development project; only the current default branch is maintained on a best-effort basis. There is no guaranteed response time or security certification.

Experimental, not independently audited. Do not use for real secrets. Offline password guessing, malware, weak passphrases, OS-level compromise and residual copies remain risks. The CLI leaves original data intact; use disposable files in a private directory. Sensitive buffers are best-effort zeroized.

## Responsible disclosure

For suspected vulnerabilities, prefer the repository's [Security tab](https://github.com/0xCLUTCH404/CLUTCH-SecureVault/security) if private vulnerability reporting is enabled. Otherwise contact [the maintainer](https://github.com/0xCLUTCH404) privately through a method you already have permission to use; do not post exploit details, credentials or personal data in a public issue. Include affected revision, impact, a minimal sanitized reproduction and suggested mitigation. Wait for coordination before public disclosure.

Only test systems and data you own or have explicit permission to assess.

## Studio preview boundaries

Existing file-format and 64 MiB bounds remain. Backups need hard-link support for no-overwrite publication. No key manager, hardware security, streaming, or independent audit; disposable data only.

Review exports and use authorized data only. This preview has not undergone independent security assessment.

## Recovery references and snapshots

Recovery baselines are unsigned local JSON metadata, not trusted signatures or credentials. Obtain them independently from trusted storage. Strict schema, size, portable-name and collision checks prevent path traversal through baseline names; only enumerated direct entries matching expected names are opened. Final-component links, reparse points, special files and observable file replacement are refused. Each authenticated digest describes the captured ciphertext snapshot, not an assurance about subsequent writes to the original. Staging and publication require trusted parent directories and filesystem behavior; this is not a sandbox against privileged writers or hostile filesystems. No plaintext is written in the recovery checks. Private temporary ciphertext may remain after a crash. A readiness pass is not an actual restore test, an independent cryptographic review or a guarantee of long-term recoverability.
