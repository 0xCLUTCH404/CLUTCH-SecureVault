"""Bounded local ciphertext snapshots. Cryptographic authentication is owned by Rust."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import stat
import tempfile

MAGIC = b"CLUTCHSV\x01"
MIN_VAULT = 65
MAX_VAULT = 64 * 1024 * 1024 + MIN_VAULT
CHUNK = 1024 * 1024


def _reparse(info):
    return bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _signature(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _regular(info):
    return stat.S_ISREG(info.st_mode) and not _reparse(info)


def trusted_directory(value):
    path = Path(value).absolute()
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or _reparse(info):
        raise ValueError("Choose a trusted, non-link directory")
    return path


@contextmanager
def stable_reader(value, limit, minimum=1):
    """Reject leaf links, special files, oversized input and observable replacement.

    Parent directories must be trusted. This is not a defense against a privileged
    process or a malicious filesystem; only the bytes actually captured are attested.
    """
    path = Path(value).absolute()
    before = path.lstat()
    if not _regular(before) or not minimum <= before.st_size <= limit:
        raise ValueError("Expected a regular, non-link file within size limits")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if os.name == "nt":
        from windows_file import open_readonly
        fd = open_readonly(path)
    else:
        fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        # On Windows path-stat and descriptor-stat may represent identity
        # differently. The native handle blocks writes/deletion and reparse points.
        locked = path.lstat()
        if (not _regular(opened) or not _regular(locked)
                or _signature(before) != _signature(locked)
                or opened.st_size != locked.st_size
                or (os.name != "nt" and _signature(opened) != _signature(before))):
            raise ValueError("Input changed before reading")
        yield stream, opened.st_size
        ended = os.fstat(stream.fileno())
        current = path.lstat()
        if not _regular(current) or _signature(opened) != _signature(ended) or _signature(before) != _signature(current):
            raise ValueError("Input changed during reading")


def fingerprint(value, output=None):
    """Hash a bounded v1 ciphertext file; optionally capture its exact bytes."""
    with stable_reader(value, MAX_VAULT, MIN_VAULT) as (source, size):
        header = source.read(len(MAGIC))
        if header != MAGIC:
            raise ValueError("Not a supported v1 vault header")
        digest = hashlib.sha256(header)
        total = len(header)
        if output is not None:
            output.write(header)
        while True:
            chunk = source.read(CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > size or total > MAX_VAULT:
                raise ValueError("Vault grew while reading")
            digest.update(chunk)
            if output is not None:
                output.write(chunk)
        if total != size:
            raise ValueError("Vault length changed while reading")
    return total, digest.hexdigest()


def read_small(value, limit):
    with stable_reader(value, limit) as (stream, size):
        data = stream.read(limit + 1)
        if len(data) != size:
            raise ValueError("Input length changed while reading")
    return data


@contextmanager
def captured_ciphertext(source, parent=None, *, durable=False):
    """One bounded private staging file; never stage plaintext."""
    with tempfile.TemporaryDirectory(prefix=".clutch-ciphertext-", dir=parent) as temporary:
        path = Path(temporary) / "snapshot.vault"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "wb") as output:
            result = fingerprint(source, output)
            output.flush()
            if durable:
                os.fsync(output.fileno())
        yield path, result


def authenticate_capture(backend, path, expected, password):
    """Authenticate the captured bytes and reject any observed mutation."""
    try:
        code, _ = backend("verify", str(path), "", password, "")
    except (OSError, ValueError):
        return False
    if fingerprint(path) != expected:
        raise ValueError("Staged ciphertext changed during authentication")
    return code == 0


def inspect_authenticated(source, backend, password):
    with captured_ciphertext(source) as (path, expected):
        authenticated = authenticate_capture(backend, path, expected, password)
    return (*expected, authenticated)


def publish_backup(source, destination, backend, password):
    destination = Path(destination).absolute()
    parent = trusted_directory(destination.parent)
    if os.path.lexists(destination):
        raise ValueError("Choose a new backup file in an existing directory")
    # Capture once, authenticate the private ciphertext copy, then publish
    # exclusively. An existing or concurrently created destination is untouched.
    with captured_ciphertext(source, parent, durable=True) as (staged, expected):
        if not authenticate_capture(backend, staged, expected, password):
            raise ValueError("Encrypted backup did not authenticate; destination not published")
        os.link(staged, destination)
    # The source is not overwritten; no plaintext is ever written by this flow.
    return expected
