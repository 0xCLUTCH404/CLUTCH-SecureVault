"""Vault inventory and authenticated encrypted-copy workflow using the existing Rust backend.

This module deliberately does not implement any cryptography or new vault format.
"""
from collections import Counter
import hashlib
import os
from pathlib import Path
import stat
import tempfile
from studio_common import Field, Operation, Report

MAX_VAULT=64*1024*1024+65
MIN_VAULT=65
MAGIC=b"CLUTCHSV\x01"


def structural(path):
    p=Path(path).absolute()
    if p.is_symlink() or not p.is_file(): raise ValueError("Select a regular vault file")
    with p.open("rb") as f:
        start=os.fstat(f.fileno())
        if not stat.S_ISREG(start.st_mode) or not MIN_VAULT<=start.st_size<=MAX_VAULT: raise ValueError("Vault size outside v1 format limits")
        head=f.read(9)
        if head!=MAGIC: raise ValueError("Not a supported v1 vault header")
        h=hashlib.sha256(head);n=len(head)
        for chunk in iter(lambda:f.read(1024*1024),b""):
            n+=len(chunk)
            if n>MAX_VAULT: raise ValueError("File exceeded vault size limit")
            h.update(chunk)
        end=os.fstat(f.fileno())
    if n!=start.st_size or (start.st_mtime_ns,start.st_size)!=(end.st_mtime_ns,end.st_size): raise ValueError("Vault changed during read")
    return n,h.hexdigest()


def selected(paths):
    if not paths or len(paths)>25: raise ValueError("Choose one to 25 vault files")
    return [Path(p).absolute() for p in paths]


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
                size,digest=structural(p)
                code,_=backend("verify",str(p),"",v["password"],"")
                # Avoid asserting a digest for different bytes if the file changed during verification.
                after=structural(p)
                valid=code==0 and after==(size,digest)
                rows.append({"file":p.name,"sha256":digest if valid else "","status":"Authenticated" if valid else "Not authenticated"})
            except (OSError,ValueError): rows.append({"file":p.name,"sha256":"","status":"Not authenticated"})
        counts=Counter(r['status'] for r in rows)
        return Report("Batch vault authentication",("file","status","sha256"),rows,{"Selected":len(rows),"Authenticated":counts['Authenticated'],"Not authenticated":counts['Not authenticated']},dict(counts),["Uses one explicitly entered passphrase for selected vault files. No plaintext output; files and passphrases are not stored in the workspace. A trusted local directory is required."])
    def backup(v):
        source=Path(v["source"]).absolute();destination=Path(v["destination"]).absolute()
        if destination.exists() or destination.is_symlink() or not destination.parent.is_dir(): raise ValueError("Choose a new backup file in an existing directory")
        size,digest=structural(source)
        temp_name=None
        try:
            # Copy ciphertext into the destination filesystem, authenticate the copy, then publish no-clobber.
            with tempfile.NamedTemporaryFile(prefix=".clutch-encrypted-",dir=destination.parent,delete=False) as out:
                temp_name=Path(out.name);h=hashlib.sha256();count=0
                with source.open("rb") as inp:
                    if not stat.S_ISREG(os.fstat(inp.fileno()).st_mode): raise ValueError("Source is not regular")
                    for chunk in iter(lambda:inp.read(1024*1024),b""):
                        count+=len(chunk)
                        if count>MAX_VAULT: raise ValueError("Encrypted copy exceeds supported limit")
                        h.update(chunk);out.write(chunk)
                if count!=size or h.hexdigest()!=digest: raise ValueError("Source changed during backup")
                out.flush();os.fsync(out.fileno())
            code,_=backend("verify",str(temp_name),"",v["password"],"")
            if code or structural(temp_name)!=(size,digest): raise ValueError("Encrypted backup did not authenticate; destination not published")
            # Atomic exclusive publication on filesystems supporting hard links.
            os.link(temp_name,destination)
        finally:
            if temp_name is not None: temp_name.unlink(missing_ok=True)
        return Report("Authenticated ciphertext backup",("file","bytes","sha256","status"),[{"file":destination.name,"bytes":size,"sha256":digest,"status":"Copied and authenticated"}],{"Backups":1,"Bytes":size},notes=["Verified encrypted copy; no plaintext is written. Hard-link publication requires filesystem support. This is not a full vault recovery/key-management system. Test restores separately; independent review remains required."])
    source=Field("source","Source file","file");dest=Field("destination","New destination","save");pw=Field("password","Passphrase","secret")
    return [Operation("Encrypt file","Encrypt one disposable file using the existing Rust engine; experimental, 64 MiB plaintext limit.",(source,dest,pw,Field("confirm","Confirm passphrase","secret")),single("encrypt")),Operation("Decrypt file","Authenticate and decrypt to a new file without overwriting existing data.",(source,dest,pw),single("decrypt")),Operation("Vault inventory","Inventory encrypted files and ciphertext SHA-256 fingerprints without a passphrase.",(Field("files","Encrypted vault files","files"),),inventory),Operation("Authenticate vaults","Authenticate up to 25 encrypted files, without plaintext output.",(Field("files","Encrypted vault files","files"),pw),verify_many),Operation("Verified encrypted backup","Copy encrypted bytes, authenticate the copy and publish to a new destination; no plaintext.",(source,dest,pw),backup)]
