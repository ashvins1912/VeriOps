"""Transactional local metadata; legacy JSON is imported once, never rewritten."""
from contextlib import contextmanager,closing
from pathlib import Path
import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime,timezone
from .security import redact_data,evidence_path
from .owner_identity import inspect_owner,owner_gone

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True)

def pack(value):
    payload=canonical(redact_data(value))
    return payload,hashlib.sha256(payload.encode()).hexdigest()

def unpack(payload,digest):
    if hashlib.sha256(payload.encode()).hexdigest()!=digest:
        raise ValueError("Metadata integrity check failed.")
    return json.loads(payload)

class StateStore:
    def __init__(self,path):
        self.path=Path(path).absolute()
        if self.path.is_symlink():
            raise ValueError("Unsafe database path.")
        self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        # Create with restrictive permissions; SQLite sidecars inherit the DB mode.
        for suffix in ('-wal','-shm'):
            if Path(str(self.path)+suffix).is_symlink():
                raise ValueError('Unsafe database sidecar path.')
        fd=os.open(self.path,os.O_CREAT|os.O_RDWR|getattr(os,'O_NOFOLLOW',0),0o600)
        os.close(fd)
        with closing(self.connect()) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS migrations (key TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS operations (namespace TEXT PRIMARY KEY, owner TEXT NOT NULL, pid INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS audit_events (seq INTEGER PRIMARY KEY, namespace TEXT NOT NULL, action TEXT NOT NULL, subject TEXT NOT NULL, created_at TEXT NOT NULL, payload_digest TEXT NOT NULL, previous_digest TEXT NOT NULL, digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS remediation_receipts (seq INTEGER PRIMARY KEY, namespace TEXT NOT NULL, project_id TEXT NOT NULL, payload TEXT NOT NULL, digest TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS remediation_receipt_project ON remediation_receipts(namespace,project_id,seq DESC);
            CREATE TABLE IF NOT EXISTS execution_receipts (seq INTEGER PRIMARY KEY, namespace TEXT NOT NULL, project_id TEXT NOT NULL, payload TEXT NOT NULL, digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS workspaces (namespace TEXT NOT NULL,id TEXT NOT NULL,payload TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(namespace,id));
            CREATE TABLE IF NOT EXISTS projects (namespace TEXT NOT NULL,id TEXT NOT NULL,payload TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(namespace,id));
            CREATE TABLE IF NOT EXISTS runs (namespace TEXT NOT NULL,id TEXT NOT NULL,project_id TEXT,status TEXT NOT NULL,created_at TEXT NOT NULL,payload TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(namespace,id));
            CREATE TABLE IF NOT EXISTS local_scan_jobs (
                namespace TEXT NOT NULL,id TEXT NOT NULL,request_key TEXT NOT NULL,status TEXT NOT NULL,created REAL NOT NULL,payload TEXT NOT NULL,digest TEXT NOT NULL,
                PRIMARY KEY(namespace,id),UNIQUE(namespace,request_key));
            CREATE UNIQUE INDEX IF NOT EXISTS active_local_scan ON local_scan_jobs(namespace) WHERE status='running';
            CREATE INDEX IF NOT EXISTS local_scan_queue ON local_scan_jobs(namespace,status,created,id);
            CREATE UNIQUE INDEX IF NOT EXISTS active_run ON runs(namespace) WHERE status='running';
            CREATE INDEX IF NOT EXISTS project_runs ON runs(namespace,project_id,created_at DESC);
            CREATE INDEX IF NOT EXISTS project_run_status ON runs(namespace,project_id,status,created_at DESC,id DESC);
            """)
        with self.transaction() as conn:
            if "owner_identity" not in {row[1] for row in conn.execute("PRAGMA table_info(operations)")}:
                conn.execute("ALTER TABLE operations ADD COLUMN owner_identity TEXT")
    def connect(self):
        conn=sqlite3.connect(self.path,timeout=5,isolation_level=None)
        conn.execute("PRAGMA busy_timeout=5000")
        return conn
    @contextmanager
    def transaction(self):
        with closing(self.connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
    def _event(self,conn,namespace,action,subject,payload_digest):
        last=conn.execute("SELECT seq,digest FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
        seq,previous=(last[0]+1,last[1]) if last else (1,"0"*64)
        values=(seq,namespace,action,subject,datetime.now(timezone.utc).isoformat(),payload_digest,previous)
        digest=hashlib.sha256(canonical(values).encode()).hexdigest()
        conn.execute("INSERT INTO audit_events VALUES(?,?,?,?,?,?,?,?)",(*values,digest))

    def save_remediation_receipt(self,namespace,project_id,receipt):
        from .assurance_models import digest as evidence_digest
        if (receipt.get("project_id")!=project_id or receipt.get("production_approved") is not False
                or receipt.get("receipt_sha256")!=evidence_digest({k:v for k,v in receipt.items() if k!="receipt_sha256"})
                or redact_data(receipt)!=receipt):
            raise ValueError("Invalid remediation receipt.")
        payload,checksum=pack(receipt)
        if len(payload.encode())>128*1024:raise ValueError("Receipt budget exceeded.")
        with self.transaction() as conn:
            if not conn.execute("SELECT 1 FROM projects WHERE namespace=? AND id=?",(namespace,project_id)).fetchone():
                raise ValueError("Unknown project.")
            conn.execute("INSERT INTO remediation_receipts(namespace,project_id,payload,digest) VALUES(?,?,?,?)",(namespace,project_id,payload,checksum))
            self._event(conn,namespace,"remediation.scoped_receipt",project_id,checksum)
            # Bounded recent history; audit-chain digests remain append-only.
            conn.execute("DELETE FROM remediation_receipts WHERE namespace=? AND project_id=? AND seq NOT IN (SELECT seq FROM remediation_receipts WHERE namespace=? AND project_id=? ORDER BY seq DESC LIMIT 100)",(namespace,project_id,namespace,project_id))

    def remediation_history(self,namespace,project_id):
        with closing(self.connect()) as conn:
            if not conn.execute("SELECT 1 FROM projects WHERE namespace=? AND id=?",(namespace,project_id)).fetchone():
                raise ValueError("Unknown project.")
            return [unpack(p,d) for p,d in conn.execute("SELECT payload,digest FROM remediation_receipts WHERE namespace=? AND project_id=? ORDER BY seq DESC LIMIT 100",(namespace,project_id))]

    def audit_integrity(self):
        previous="0"*64;expected=1
        with closing(self.connect()) as conn:
            for row in conn.execute("SELECT seq,namespace,action,subject,created_at,payload_digest,previous_digest,digest FROM audit_events ORDER BY seq"):
                if row[0]!=expected or row[-2]!=previous or hashlib.sha256(canonical(row[:-1]).encode()).hexdigest()!=row[-1]:
                    return {"valid":False,"events_checked":expected-1,"head_digest":previous}
                previous=row[-1];expected+=1
        return {"valid":True,"events_checked":expected-1,"head_digest":previous}

    def _projects(self,conn,namespace):
        return {i:unpack(p,d) for i,p,d in conn.execute("SELECT id,payload,digest FROM projects WHERE namespace=?",(namespace,))}
    def projects(self,namespace):
        with closing(self.connect()) as conn:
            return self._projects(conn,namespace)
    @contextmanager
    def edit_projects(self,namespace):
        with self.transaction() as conn:
            old=self._projects(conn,namespace)
            before={k:pack(v)[1] for k,v in old.items()}
            records=dict(old)
            yield records
            for key in old.keys()-records.keys():
                for (payload,) in conn.execute("SELECT payload FROM workspaces WHERE namespace=?",(namespace,)):
                    if key in json.loads(payload)["projects"]:
                        raise ValueError("Remove project from workspace before unregistering it.")
                conn.execute("DELETE FROM remediation_receipts WHERE namespace=? AND project_id=?",(namespace,key))
                conn.execute("DELETE FROM projects WHERE namespace=? AND id=?",(namespace,key))
                self._event(conn,namespace,"project.removed",key,before[key])
            for key,value in records.items():
                payload,digest=pack(value)
                if before.get(key)==digest:
                    continue
                conn.execute("INSERT INTO projects VALUES(?,?,?,?) ON CONFLICT(namespace,id) DO UPDATE SET payload=excluded.payload,digest=excluded.digest",(namespace,key,payload,digest))
                self._event(conn,namespace,"project.updated" if key in before else "project.added",key,digest)
    def authorize_execution(self,namespace,project_id,head,note,root):
        with self.transaction() as conn:
            record=self._projects(conn,namespace).get(project_id)
            if not record or record.get("connected_via")!="web" or record.get("clone_mode")!="full" or record.get("root")!=root or record.get("head_sha",head)!=head:
                raise ValueError("Managed full-history revision required.")
            receipt={"project_id":project_id,"head_sha":head,"operator_note":note,"trusted_at":datetime.now(timezone.utc).isoformat(),"actor":"local operator"}
            payload,digest=pack(receipt)
            conn.execute("INSERT INTO execution_receipts(namespace,project_id,payload,digest) VALUES(?,?,?,?)",(namespace,project_id,payload,digest))
            self._event(conn,namespace,"project.execution_authorized",project_id,digest)
            record.update(trusted=True,trust_execution=True,head_sha=head,trusted_head_sha=head,trusted_at=receipt["trusted_at"],recipe=None)
            payload,digest=pack(record)
            conn.execute("UPDATE projects SET payload=?,digest=? WHERE namespace=? AND id=?",(payload,digest,namespace,project_id))
            self._event(conn,namespace,"project.updated",project_id,digest)
            return receipt

    def save_workspace(self,namespace,record):
        with self.transaction() as conn:
            projects=self._projects(conn,namespace)
            if any(p not in projects for p in record["projects"]):
                raise ValueError("Unknown workspace member.")
            payload,digest=pack(record)
            conn.execute("INSERT INTO workspaces VALUES(?,?,?,?) ON CONFLICT(namespace,id) DO UPDATE SET payload=excluded.payload,digest=excluded.digest",(namespace,record["id"],payload,digest))
            self._event(conn,namespace,"workspace.saved",record["id"],digest)
    def delete_workspace(self,namespace,ident):
        with self.transaction() as conn:
            row=conn.execute("SELECT digest FROM workspaces WHERE namespace=? AND id=?",(namespace,ident)).fetchone()
            if not row:
                raise ValueError("Unknown workspace.")
            conn.execute("DELETE FROM workspaces WHERE namespace=? AND id=?",(namespace,ident))
            self._event(conn,namespace,"workspace.removed",ident,row[0])
    def workspaces(self,namespace):
        with closing(self.connect()) as conn:
            return [unpack(p,d) for p,d in conn.execute("SELECT payload,digest FROM workspaces WHERE namespace=? ORDER BY id",(namespace,))]
    def migrate_projects(self,legacy):
        legacy=Path(legacy)
        namespace=str(legacy)
        key="projects:"+namespace
        with self.transaction() as conn:
            if conn.execute("SELECT 1 FROM migrations WHERE key=?",(key,)).fetchone():
                return
            if legacy.exists() or legacy.is_symlink():
                data=json.loads(evidence_path(legacy.parent,legacy).read_text(encoding="utf-8"))
                if not isinstance(data,dict):
                    raise ValueError("Invalid legacy project registry.")
                for ident,record in data.items():
                    if not isinstance(record,dict) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}",ident) or not isinstance(record.get("root"),str):
                        raise ValueError("Invalid legacy project record.")
                    fields={"id","root","path","recipe","trusted","trust_execution","connected_via","provider","remote_url","default_branch","clone_mode","last_synced_at"}
                    payload,digest=pack({k:v for k,v in record.items() if k in fields})
                    result=conn.execute("INSERT OR IGNORE INTO projects VALUES(?,?,?,?)",(namespace,ident,payload,digest))
                    if result.rowcount:
                        self._event(conn,namespace,"project.migrated",ident,digest)
            conn.execute("INSERT INTO migrations VALUES(?)",(key,))
    def _save_run(self,conn,namespace,record):
        payload,digest=pack(record)
        old=conn.execute("SELECT digest FROM runs WHERE namespace=? AND id=?",(namespace,record["id"])).fetchone()
        if old and old[0]==digest:
            return
        conn.execute("INSERT INTO runs VALUES(?,?,?,?,?,?,?) ON CONFLICT(namespace,id) DO UPDATE SET project_id=excluded.project_id,status=excluded.status,created_at=excluded.created_at,payload=excluded.payload,digest=excluded.digest",(namespace,record["id"],record.get("project_id"),record["status"],record["created_at"],payload,digest))
        self._event(conn,namespace,"run."+record["status"],record["id"],digest)
    def begin_operation(self,namespace,owner):
        with self.transaction() as conn:
            current=conn.execute("SELECT pid,owner_identity FROM operations WHERE namespace=?",(namespace,)).fetchone()
            if current and owner_gone(*current):
                conn.execute("DELETE FROM operations WHERE namespace=?",(namespace,))
            if conn.execute("SELECT 1 FROM operations WHERE namespace=?",(namespace,)).fetchone() or conn.execute("SELECT 1 FROM runs WHERE namespace=? AND status='running'",(namespace,)).fetchone():
                raise RuntimeError("An audit or repository operation is already running.")
            conn.execute("INSERT INTO operations(namespace,owner,pid,owner_identity) VALUES(?,?,?,?)",(namespace,owner,os.getpid(),inspect_owner(os.getpid())[1]))

    def end_operation(self,namespace,owner):
        with self.transaction() as conn:
            conn.execute("DELETE FROM operations WHERE namespace=? AND owner=?",(namespace,owner))

    def save_run(self,namespace,record,operation=None):
        try:
            with self.transaction() as conn:
                if record['status']=='running':
                    current=conn.execute('SELECT owner FROM operations WHERE namespace=?',(namespace,)).fetchone()
                    if current and current[0]!=operation:
                        raise RuntimeError('A repository operation is already running.')
                self._save_run(conn,namespace,record)
        except sqlite3.IntegrityError:
            raise RuntimeError("An audit is already running.") from None
    def recover_interrupted(self,namespace):
        from .progress import finish
        recovered=[]
        with self.transaction() as conn:
            rows=conn.execute("SELECT payload,digest FROM runs WHERE namespace=? AND status='running'",(namespace,)).fetchall()
            for payload,digest in rows:
                record=unpack(payload,digest)
                if not owner_gone(record.get("owner_pid"),record.get("owner_identity")):continue
                record.update(status="blocked",finished_at=datetime.now(timezone.utc).isoformat(),error="Previous audit owner exited; review evidence before retrying.")
                if record.get("progress"):record["progress"]=finish(record["progress"],"blocked")
                self._save_run(conn,namespace,record)
                recovered.append(record["id"])
        return recovered
    def has_running(self,namespace):
        with closing(self.connect()) as conn:
            return conn.execute("SELECT 1 FROM runs WHERE namespace=? AND status=\x27running\x27 LIMIT 1",(namespace,)).fetchone() is not None
    def progress_summary(self,namespace,project_ids):
        """Read only metadata needed by the repository status poll."""
        result=[];counts={}
        with closing(self.connect()) as conn:
            conn.execute("BEGIN")
            for project in project_ids:
                args=(namespace,project)
                counts[project]=conn.execute("SELECT count(*) FROM runs WHERE namespace=? AND project_id=?",args).fetchone()[0]
                active=conn.execute("SELECT payload,digest FROM runs WHERE namespace=? AND project_id=? AND status='running' LIMIT 1",args).fetchone()
                latest=active or conn.execute("SELECT payload,digest FROM runs WHERE namespace=? AND project_id=? ORDER BY created_at DESC,id DESC LIMIT 1",args).fetchone()
                scan=conn.execute("SELECT payload,digest FROM runs WHERE namespace=? AND project_id=? AND status='scanned' AND coalesce(json_extract(payload,'$.mode'),'scan') NOT IN ('runtime','reviewed-command') ORDER BY created_at DESC,id DESC LIMIT 1",args).fetchone()
                if latest:result.append(unpack(*latest))
                if scan and scan!=latest:result.append(unpack(*scan))
            conn.commit()
        return result,counts
    def runs_page(self,namespace,project_id,limit=100,before=None):
        if type(limit) is not int or not 1<=limit<=100:raise ValueError("History page size must be 1–100.")
        with closing(self.connect()) as conn:
            args=[namespace,project_id]
            query="SELECT payload,digest FROM runs WHERE namespace=? AND project_id=?"
            if before is not None:
                cursor=conn.execute("SELECT created_at,id FROM runs WHERE namespace=? AND project_id=? AND id=?",(namespace,project_id,before)).fetchone()
                if not cursor:raise ValueError("Unknown history cursor.")
                query+=" AND (created_at,id)<(?,?)"
                args.extend(cursor)
            return [unpack(p,d) for p,d in conn.execute(query+" ORDER BY created_at DESC,id DESC LIMIT ?",[*args,limit])]
    def runs(self,namespace,project_id=None):
        with closing(self.connect()) as conn:
            query="SELECT payload,digest FROM runs WHERE namespace=?"
            args=[namespace]
            if project_id is not None:
                query+=" AND project_id=?"
                args.append(project_id)
            return [unpack(p,d) for p,d in conn.execute(query+" ORDER BY created_at DESC,id DESC",args)]
    def run(self,namespace,run_id):
        with closing(self.connect()) as conn:
            row=conn.execute("SELECT payload,digest FROM runs WHERE namespace=? AND id=?",(namespace,run_id)).fetchone()
            return unpack(*row) if row else None
    def migrate_runs(self,directory):
        directory=Path(directory)
        namespace=str(directory)
        key="runs:"+namespace
        with self.transaction() as conn:
            if conn.execute("SELECT 1 FROM migrations WHERE key=?",(key,)).fetchone():
                return
            for path in directory.glob("*/run.json"):
                record=json.loads(evidence_path(directory,path).read_text(encoding="utf-8"))
                if not isinstance(record,dict) or record.get("id")!=path.parent.name or not re.fullmatch(r"[0-9a-f]{32}",record["id"]):
                    raise ValueError("Invalid legacy run.")
                if record.get("status")=="running":
                    record.update(status="blocked",error="Legacy run interrupted before migration.")
                if not conn.execute("SELECT 1 FROM runs WHERE namespace=? AND id=?",(namespace,record["id"])).fetchone():
                    self._save_run(conn,namespace,record)
            conn.execute("INSERT INTO migrations VALUES(?)",(key,))
