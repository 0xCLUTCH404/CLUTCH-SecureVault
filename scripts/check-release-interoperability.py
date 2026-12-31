"""Cross-implementation check of a trusted SecureVault Rust backend.

Uses disposable bytes only. Requires separately installed cryptography and PyNaCl.
Run: python scripts/check-release-interoperability.py PATH_TO_BACKEND
"""
import argparse
import pathlib
import subprocess
import tempfile

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
)


def check(backend: pathlib.Path) -> None:
    password = b"disposable-interoperability-test"

    def run(*args, expected=0, encrypt=False, phrase=password):
        data = phrase + b"\n" + (phrase + b"\n" if encrypt else b"")
        result = subprocess.run(
            [str(backend), "--passphrase-stdin", *map(str, args)],
            input=data,
            capture_output=True,
            timeout=60,
            check=False,
        )
        if (result.returncode == 0) != (expected == 0):
            raise RuntimeError(f"Unexpected exit code: {result.returncode}")
        return result

    with tempfile.TemporaryDirectory(prefix="securevault-interop-") as directory:
        root = pathlib.Path(directory)
        source = root / "synthetic.bin"
        first, second = root / "first.vault", root / "second.vault"
        restored, refused = root / "restored.bin", root / "refused.bin"
        original = bytes(range(256)) * 16
        source.write_bytes(original)

        run("encrypt", source, first, encrypt=True)
        run("encrypt", source, second, encrypt=True)
        a, b = first.read_bytes(), second.read_bytes()
        assert a[:9] == b"CLUTCHSV\x01" and b[:9] == a[:9]
        assert a[9:25] != b[9:25] and a[25:49] != b[25:49]
        key = Argon2id(
            salt=a[9:25], length=32, iterations=3, lanes=4, memory_cost=65536
        ).derive(password)
        assert crypto_aead_xchacha20poly1305_ietf_decrypt(a[49:], a[:49], a[25:49], key) == original

        # Fixed salt/nonce used only for disposable test vectors, never production.
        for index, plain in enumerate((b"", original)):
            salt = bytes([index]) * 16
            nonce = bytes([index + 2]) * 24
            header = b"CLUTCHSV\x01" + salt + nonce
            reference_key = Argon2id(
                salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536
            ).derive(password)
            reference = root / f"reference-{index}.vault"
            reference.write_bytes(header + crypto_aead_xchacha20poly1305_ietf_encrypt(
                plain, header, nonce, reference_key
            ))
            target = root / f"reference-{index}.out"
            run("verify", reference)
            run("decrypt", reference, target)
            assert target.read_bytes() == plain

        run("verify", first)
        run("decrypt", first, restored)
        assert restored.read_bytes() == original and source.read_bytes() == original

        damaged = root / "damaged.vault"
        for offset in (0, 8, 9, 25, 49, len(a) - 1):
            corrupted = bytearray(a)
            corrupted[offset] ^= 1
            damaged.write_bytes(corrupted)
            run("verify", damaged, expected=1)
            run("decrypt", damaged, refused, expected=1)
            assert not refused.exists()
        for truncated in (a[:48], a[:-1], a + b"\x00"):
            damaged.write_bytes(truncated)
            run("decrypt", damaged, refused, expected=1)
            assert not refused.exists()
        run("verify", first, expected=1, phrase=b"incorrect-test-phrase")
        run("decrypt", first, restored, expected=1)
        assert restored.read_bytes() == original

    print("PASS: bidirectional independent interoperability (empty/binary), distinct salt/nonce, round-trip, tamper rejection, wrong password rejection, no-clobber.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", type=pathlib.Path)
    args = parser.parse_args()
    check(args.backend.resolve(strict=True))
