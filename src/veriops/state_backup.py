"""SQLite metadata backup and non-destructive recovery drill; no artifact backup."""
from contextlib import closing
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import time
from .store import canonical,unpack

def _regular(path):
    path=Path(path).absolute()
    if path.is_symlink() or not path.is_file():raise ValueError("Regular database file required.")
    for suffix in ("-wal","-shm","-journal"):
        side=Path(str(path)+suffix)
        if side.is_symlink() or (side.exists() and not side.is_file()):raise ValueError("Unsafe database sidecar.")
    return path

def _digest(path):
    digest=hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda:stream.read(1024*1024),b""):digest.update(block)
    return digest.hexdigest()

def _readonly(path):
    conn=sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=5)
    conn.execute("PRAGMA query_only=ON")
    conn.execute("PRAGMA trusted_schema=OFF")
    return conn

def _verify(conn,deadline):
    def progress():return int(time.monotonic()>deadline)
    conn.set_progress_handler(progress,1000)
    try:
        if conn.execute("PRAGMA integrity_check").fetchall()!=[("ok",)]:raise ValueError("SQLite integrity check failed.")
        if conn.execute("PRAGMA foreign_key_check").fetchone():raise ValueError("Foreign key integrity check failed.")
        counts={}
        for table in ("projects","workspaces","runs","execution_receipts"):
            # Fixed names only; payloads never emitted.
            counts[table]=0
            for payload,digest in conn.execute(f"SELECT payload,digest FROM {table}"):
                if time.monotonic()>deadline:raise TimeoutError("Metadata verification deadline.")
                unpack(payload,digest)
                counts[table]+=1
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='local_scan_jobs'").fetchone():
            counts["local_scan_jobs"]=0
            for payload,digest in conn.execute("SELECT payload,digest FROM local_scan_jobs"):
                if time.monotonic()>deadline:raise TimeoutError("Metadata verification deadline.")
                unpack(payload,digest);counts["local_scan_jobs"]+=1
        previous="0"*64;expected=1
        for row in conn.execute("SELECT seq,namespace,action,subject,created_at,payload_digest,previous_digest,digest FROM audit_events ORDER BY seq"):
            if time.monotonic()>deadline:raise TimeoutError("Audit verification deadline.")
            if row[0]!=expected or row[-2]!=previous or hashlib.sha256(canonical(row[:-1]).encode()).hexdigest()!=row[-1]:raise ValueError("Audit chain integrity check failed.")
            previous=row[-1];expected+=1
        counts["audit_events"]=expected-1
        counts["active_runs"]=conn.execute("SELECT count(*) FROM runs WHERE status='running'").fetchone()[0]
        counts["active_operations"]=conn.execute("SELECT count(*) FROM operations").fetchone()[0]
        return {"counts":counts,"audit_head":previous}
    finally:conn.set_progress_handler(None,0)

def _snapshot(source,destination):
    deadline=time.monotonic()+120
    def progress(status,remaining,total):
        if time.monotonic()>deadline:raise TimeoutError("Backup deadline exceeded.")
    with closing(_readonly(source)) as reader, closing(sqlite3.connect(destination,timeout=5)) as writer:
        reader.backup(writer,pages=128,progress=progress,sleep=.05)
        writer.execute("PRAGMA journal_mode=DELETE")
        writer.commit()
        return _verify(writer,deadline)

def backup_state(source,destination):
    source=_regular(source)
    destination=Path(destination).absolute()
    if destination.resolve()==source.resolve():raise ValueError("Backup destination must differ from source.")
    parent=destination.parent
    if parent.is_symlink() or not parent.is_dir():raise ValueError("Existing private backup directory required.")
    info=parent.stat()
    if os.name=="posix" and (info.st_uid!=os.getuid() or info.st_mode&0o077):raise ValueError("Backup directory must be private.")
    for suffix in ("-wal","-shm","-journal"):
        side=Path(str(destination)+suffix)
        if side.exists() or side.is_symlink():raise ValueError("Backup sidecar already exists.")
    fd=os.open(destination,os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,"O_NOFOLLOW",0),0o600)
    os.close(fd)
    start=time.monotonic()
    try:
        evidence=_snapshot(source,destination)
        with destination.open("rb") as stream:os.fsync(stream.fileno())
        return {"valid":True,"sha256":_digest(destination),"duration_seconds":round(time.monotonic()-start,3),**evidence,"scope":"Local SQLite metadata only; not run artifacts or production recovery."}
    except BaseException:
        destination.unlink(missing_ok=True)
        raise

def recovery_drill(backup,expected_sha256):
    backup=_regular(backup)
    if not isinstance(expected_sha256,str) or not re.fullmatch(r"[a-f0-9]{64}",expected_sha256):raise ValueError("Expected backup SHA-256 required.")
    if any(Path(str(backup)+suffix).exists() for suffix in ("-wal","-shm","-journal")):raise ValueError("Backup must be a standalone snapshot.")
    if _digest(backup)!=expected_sha256:raise ValueError("Backup digest mismatch.")
    start=time.monotonic()
    with tempfile.TemporaryDirectory(prefix="veriops-recovery-") as folder:
        target=Path(folder)/"restored.sqlite"
        result=backup_state(backup,target)
        if _digest(backup)!=expected_sha256:raise ValueError("Backup changed during recovery.")
        return {"valid":True,"backup_sha256":expected_sha256,"duration_seconds":round(time.monotonic()-start,3),"counts":result["counts"],"audit_head":result["audit_head"],"scope":"Verified isolated temporary metadata restore; no live replacement, artifact recovery or production RTO/RPO claim."}
