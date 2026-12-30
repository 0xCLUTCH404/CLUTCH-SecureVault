"""Portable, inert recovery baselines and no-plaintext recovery readiness checks."""
from collections import Counter
import hashlib
import os
from pathlib import Path
import re
import unicodedata

from studio_common import Report, strict_json
from vault_files import MIN_VAULT, MAX_VAULT, inspect_authenticated, read_small, trusted_directory

BASELINE_PURPOSE = "securevault-recovery-baseline/v1"
BASELINE_TITLE = "Authenticated recovery baseline"
BASELINE_COLUMNS = ("file", "bytes", "sha256", "status")
MAX_FILES = 25
MAX_DIRECTORY_ENTRIES = 200
MAX_BASELINE_BYTES = 1024 * 1024
BASELINE_FIELDS = {"schema", "title", "columns", "rows", "metrics", "chart", "notes", "edges", "metadata"}
RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10)), *(f"{prefix}{i}" for prefix in ("COM", "LPT") for i in "¹²³")}


def name_key(name):
    """Portable name identity; do not turn untrusted manifest strings into paths."""
    if (not isinstance(name, str) or not 1 <= len(name) <= 240
            or name in (".", "..") or name[-1] in ". "
            or any(c in '<>:"/\\|?*' or unicodedata.category(c) in ("Cc", "Cf", "Cs") for c in name)
            or name.split(".", 1)[0].rstrip(" ").upper() in RESERVED):
        raise ValueError("Use portable, non-path vault filenames")
    try:
        name.encode("utf-8", "strict")
    except UnicodeError:
        raise ValueError("Invalid vault filename encoding") from None
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())


def selected_paths(values):
    if not isinstance(values, (tuple, list)) or not 1 <= len(values) <= MAX_FILES:
        raise ValueError("Choose one to 25 vault files")
    return [Path(value).absolute() for value in values]


def _portable_entries(paths):
    result = {}
    for path in paths:
        key = name_key(path.name)
        if key in result:
            raise ValueError("Vault filenames collide; select uniquely named files")
        result[key] = path
    return result


def create_baseline(values, backend):
    paths = _portable_entries(selected_paths(values["files"]))
    rows = []
    for path in paths.values():
        size, digest, valid = inspect_authenticated(path, backend, values["password"])
        if not valid:
            raise ValueError("Every selected vault must authenticate; no baseline was created")
        rows.append({"file": path.name, "bytes": size, "sha256": digest, "status": "Authenticated"})
    return Report(BASELINE_TITLE, BASELINE_COLUMNS, rows,
                  {"Vaults": len(rows), "Ciphertext bytes": sum(row["bytes"] for row in rows)},
                  {"Authenticated": len(rows)},
                  ["Each SHA-256 identifies the captured encrypted bytes authenticated by the existing Rust engine.",
                   "Export JSON and store it separately in a trusted location. This baseline is not signed or encrypted and filenames are sensitive.",
                   "One passphrase is used for this selected set; no plaintext output or passphrase is included."],
                  metadata={"purpose": BASELINE_PURPOSE, "module": "SecureVault"})


def load_baseline(path):
    raw = read_small(path, MAX_BASELINE_BYTES)
    try:
        doc = strict_json(raw.decode("utf-8-sig", "strict"))
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("Invalid recovery baseline JSON") from None
    if (not isinstance(doc, dict) or set(doc) != BASELINE_FIELDS
            or doc["schema"] != "clutch-report/v1" or doc["title"] != BASELINE_TITLE
            or doc["columns"] != list(BASELINE_COLUMNS)
            or doc["metadata"] != {"purpose": BASELINE_PURPOSE, "module": "SecureVault"}
            or not isinstance(doc["rows"], list) or not 1 <= len(doc["rows"]) <= MAX_FILES):
        raise ValueError("Expected a complete authenticated recovery baseline")
    entries = {}
    for row in doc["rows"]:
        if not isinstance(row, dict) or set(row) != set(BASELINE_COLUMNS):
            raise ValueError("Invalid baseline record")
        key = name_key(row["file"])
        if key in entries:
            raise ValueError("Duplicate or colliding baseline filenames")
        if (type(row["bytes"]) is not int or not MIN_VAULT <= row["bytes"] <= MAX_VAULT
                or not isinstance(row["sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", row["sha256"])
                or row["status"] != "Authenticated"):
            raise ValueError("Invalid baseline ciphertext size, digest or status")
        entries[key] = row
    if (not isinstance(doc["metrics"], dict) or any(type(v) is not int for v in doc["metrics"].values())
            or doc["metrics"] != {"Vaults": len(entries), "Ciphertext bytes": sum(row["bytes"] for row in entries.values())}
            or not isinstance(doc["chart"], dict) or any(type(v) is not int for v in doc["chart"].values())
            or doc["chart"] != {"Authenticated": len(entries)}
            or doc["edges"] != [] or not isinstance(doc["notes"], list) or len(doc["notes"]) > 128
            or not all(isinstance(n, str) and len(n) <= 4096 for n in doc["notes"])):
        raise ValueError("Inconsistent recovery baseline summary")
    return entries, hashlib.sha256(raw).hexdigest()


def _directory_entries(folder, baseline_path, expected):
    by_key, unexpected, names = {}, [], set()
    with os.scandir(folder) as entries:
        for index, entry in enumerate(entries, 1):
            if index > MAX_DIRECTORY_ENTRIES:
                raise ValueError("Recovery directory exceeds 200 direct entries; choose a smaller dedicated folder")
            path = Path(entry.path)
            names.add(entry.name)
            # Ignore the selected manifest itself only when it is not an expected vault.
            try:
                key = name_key(entry.name)
            except ValueError:
                unexpected.append(entry.name.encode("unicode_escape").decode("ascii"))
                continue
            if path.absolute() == baseline_path and key not in expected:
                continue
            if key in expected:
                by_key.setdefault(key, []).append(path)
            else:
                unexpected.append(entry.name)
    return by_key, unexpected, names


def check_recovery(values, backend):
    baseline_path = Path(values["baseline"]).absolute()
    expected, baseline_digest = load_baseline(baseline_path)
    folder = trusted_directory(values["directory"])
    candidates, unexpected, names = _directory_entries(folder, baseline_path, expected)
    rows = []
    for key, record in expected.items():
        matches = candidates.get(key, [])
        row = {"file": record["file"], "expected_sha256": record["sha256"], "observed_sha256": "",
               "expected_bytes": record["bytes"], "observed_bytes": None,
               "integrity": "Missing", "authentication": "Not checked"}
        if len(matches) > 1:
            row["integrity"] = "Ambiguous name"
        elif len(matches) == 1:
            candidate = matches[0]
            if candidate.name != record["file"]:
                row["integrity"] = "Name mismatch"
            else:
                try:
                    size, digest, valid = inspect_authenticated(candidate, backend, values["password"])
                    row.update(observed_bytes=size, observed_sha256=digest,
                               integrity="Match" if (size, digest) == (record["bytes"], record["sha256"]) else "Modified",
                               authentication="Authenticated" if valid else "Not authenticated")
                except (OSError, ValueError):
                    row["integrity"] = "Unreadable or invalid"
        rows.append(row)
    for name in sorted(unexpected):
        rows.append({"file": name, "expected_sha256": "", "observed_sha256": "",
                     "expected_bytes": None, "observed_bytes": None, "integrity": "Unexpected",
                     "authentication": "Not checked"})
    counts = Counter(row["integrity"] for row in rows)
    validated = sum(row["integrity"] == "Match" and row["authentication"] == "Authenticated" for row in rows)
    _, _, after_names = _directory_entries(folder, baseline_path, expected)
    directory_changed = names != after_names
    ready = validated == len(expected) and not unexpected and not directory_changed
    return Report("Recovery readiness", ("file", "integrity", "authentication", "expected_bytes", "observed_bytes",
                  "expected_sha256", "observed_sha256"), rows,
                  {"Expected vaults": len(expected), "Matched and authenticated": validated,
                   "Unexpected entries": len(unexpected), "Directory changed": "Yes" if directory_changed else "No",
                   "Readiness": "Pass" if ready else "Review required"},
                  dict(counts),
                  ["Only direct directory entries are inspected. Unexpected items and mismatched names are not opened.",
                   "The baseline must be obtained from a trusted source; its SHA-256 identifies bytes, not its author.",
                   "A pass means every expected ciphertext matched and authenticated in its captured snapshot, with no unexpected or observably changed directory names. Checks are not an atomic multi-file snapshot or a plaintext restore test.",
                   "No original file is modified, and no plaintext output, passphrase or backend error text is retained."],
                  metadata={"module": "SecureVault", "purpose": "securevault-recovery-check/v1",
                            "baseline_sha256": baseline_digest, "ready": ready, "directory_changed": directory_changed})
