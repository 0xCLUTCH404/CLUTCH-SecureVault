"""Vault inventory and authenticated encrypted-copy workflow using the existing Rust backend.

This module deliberately does not implement any cryptography or new vault format.
"""
from collections import Counter
from pathlib import Path
from studio_common import Field, Operation, Report
from vault_files import MAGIC, MIN_VAULT, MAX_VAULT, fingerprint as structural, inspect_authenticated, publish_backup
from recovery import selected_paths as selected, create_baseline, check_recovery


def inventory(v):
    rows=[]
    for p in selected(v["files"]):
        try:
            size,digest=structural(p);rows.append({"file":p.name,"bytes":size,"sha256":digest,"status":"Valid-looking v1 header; not authenticated"})
        except (OSError,ValueError): rows.append({"file":p.name,"bytes":None,"sha256":"","status":"Unsupported or unreadable"})
    counts=Counter(r['status'] for r in rows)
    return Report("Vault inventory",("file","bytes","sha256","status"),rows,{"Files":len(rows),"Header recognized":sum(bool(r['sha256']) for r in rows)},dict(counts),["Inventory reads encrypted bytes only. A matching header or SHA-256 digest is not proof of authenticity. Use Authenticate vaults for password-based authentication."])


def operations(backend=None):
    if backend is None:
        raise ValueError("The existing Rust vault backend is required")
    def single(action):
        def run(v):
            source=Path(v["source"]).absolute()
            if source.is_symlink() or not source.is_file(): raise ValueError("Choose a non-link regular source file")
            destination=v.get("destination","")
            code,_=backend(action,str(source),destination,v["password"],v.get("confirm",""))
            if code!=0: raise ValueError("Vault operation failed; check the passphrase, file format, destination and engine availability. No authentication is asserted.")
            return Report("Vault operation",("operation","source","status"),[{"operation":action,"source":source.name,"status":"Authenticated" if action=="verify" else "Completed; source retained"}],{"Result":"Completed"},notes=["Existing Rust engine used unchanged; do not rely on this experimental tool for valuable secrets. The passphrase is not included in this report."])
        return run
    def verify_many(v):
        rows=[]
        for p in selected(v["files"]):
            try:
                size,digest,valid=inspect_authenticated(p,backend,v["password"])
                rows.append({"file":p.name,"sha256":digest if valid else "","status":"Authenticated" if valid else "Not authenticated"})
            except (OSError,ValueError): rows.append({"file":p.name,"sha256":"","status":"Not authenticated"})
        counts=Counter(r['status'] for r in rows)
        return Report("Batch vault authentication",("file","status","sha256"),rows,{"Selected":len(rows),"Authenticated":counts['Authenticated'],"Not authenticated":counts['Not authenticated']},dict(counts),["Uses one explicitly entered passphrase for selected vault files. No plaintext output; files and passphrases are not stored in the workspace. Authenticates a bounded private ciphertext snapshot; a trusted local directory and temporary storage are required."])
    def backup(v):
        destination=Path(v["destination"]).absolute()
        size,digest=publish_backup(v["source"],destination,backend,v["password"])
        return Report("Authenticated ciphertext backup",("file","bytes","sha256","status"),[{"file":destination.name,"bytes":size,"sha256":digest,"status":"Copied and authenticated"}],{"Backups":1,"Bytes":size},notes=["Verified encrypted copy; no plaintext is written. Hard-link publication requires filesystem support; temporary ciphertext staging is private and removed on normal completion. This is not a full vault recovery/key-management system. Test restores separately; independent review remains required."])
    source=Field("source","Source file","file");dest=Field("destination","New destination","save");pw=Field("password","Passphrase","secret")
    return [Operation("Encrypt file","Encrypt one disposable file using the existing Rust engine; experimental, 64 MiB plaintext limit.",(source,dest,pw,Field("confirm","Confirm passphrase","secret")),single("encrypt")),Operation("Decrypt file","Authenticate and decrypt to a new file without overwriting existing data.",(source,dest,pw),single("decrypt")),Operation("Vault inventory","Inventory encrypted files and ciphertext SHA-256 fingerprints without a passphrase.",(Field("files","Encrypted vault files","files"),),inventory),Operation("Authenticate vaults","Authenticate up to 25 encrypted files, without plaintext output.",(Field("files","Encrypted vault files","files"),pw),verify_many),Operation("Verified encrypted backup","Copy encrypted bytes, authenticate the copy and publish to a new destination; no plaintext.",(source,dest,pw),backup),
            Operation("Recovery baseline","Authenticate uniquely named vaults and export a portable reference manifest; no plaintext.",(Field("files","Encrypted vault files","files"),pw),lambda v:create_baseline(v,backend)),
            Operation("Recovery readiness","Check a trusted baseline against a dedicated backup folder; detect missing, changed, unexpected or unauthenticated ciphertexts.",(Field("baseline","Baseline JSON","file"),Field("directory","Backup directory","directory"),pw),lambda v:check_recovery(v,backend))]
