"""Verify the checksum-pinned distributed desktop backend using independent libraries."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

from PyInstaller.archive.readers import CArchiveReader

EXPECTED_SHA256 = "757d06f22b95f9e2aca90886ced45b25f43a72530c20b9ea55299ccb8fb942de"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("checksum", type=Path)
    args = parser.parse_args()
    exe = args.executable.resolve(strict=True)
    if exe.name != "CLUTCH-SecureVault.exe":
        raise SystemExit("Unexpected executable name")
    with exe.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != EXPECTED_SHA256 or args.checksum.read_text(
        encoding="ascii"
    ).splitlines() != [f"{digest}  {exe.name}"]:
        raise SystemExit("Published file or checksum does not match the pinned release")

    archive = CArchiveReader(str(exe))
    name = "clutch-securevault.exe"
    if name not in archive.toc:
        raise SystemExit("Expected backend is missing from package")
    backend = archive.extract(name)
    if not backend.startswith(b"MZ"):
        raise SystemExit("Expected Windows PE backend")
    with tempfile.TemporaryDirectory(prefix="securevault-release-review-") as directory:
        path = Path(directory) / name
        path.write_bytes(backend)
        print(f"Verified package SHA-256: {digest}", flush=True)
        print(f"Extracted backend SHA-256: {hashlib.sha256(backend).hexdigest()}", flush=True)
        subprocess.run(
            [sys.executable, str(Path(__file__).with_name("check-release-interoperability.py")),
             str(path)], check=True, timeout=300
        )


if __name__ == "__main__":
    main()
