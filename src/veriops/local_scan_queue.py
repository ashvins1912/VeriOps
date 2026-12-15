"""Durable local committed-source scan queue; never replay a mutation."""
from contextlib import closing
import hashlib
import os
from pathlib import Path
import re
import threading
import time
from uuid import uuid4
from .owner_identity import inspect_owner,owner_gone
from .projects import git,inventory,revision
from .store import pack,unpack

SHA=re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
KEY=re.compile(r"[A-Za-z0-9_.:-]{1,128}")

def _root_digest(root):
    return hashlib.sha256(str(Path(root).resolve()).encode()).hexdigest()

def _public(row):
    return {k:v for k,v in row.items() if k not in {"lease","lease_until","owner_pid","owner_identity","root_digest","request_key"}}

class LocalScanQueue:
    def __init__(self,registry,clock=time.time):
        self.registry=registry;self.state=registry.state;self.namespace=registry.namespace;self.clock=clock

    def _save(self,conn,row,action):
        payload,digest=pack(row)
        conn.execute("""INSERT INTO local_scan_jobs(namespace,id,request_key,status,created,payload,digest)
            VALUES(?,?,?,?,?,?,?) ON CONFLICT(namespace,id) DO UPDATE SET status=excluded.status,payload=excluded.payload,digest=excluded.digest""",
            (self.namespace,row["id"],row["request_key"],row["status"],row["created"],payload,digest))
        self.state._event(conn,self.namespace,"local_scan."+action,row["id"],digest)

    def _get(self,conn,ident):
        found=conn.execute("SELECT payload,digest FROM local_scan_jobs WHERE namespace=? AND id=?",(self.namespace,ident)).fetchone()
        if not found:raise ValueError("Unknown local scan job.")
        return unpack(*found)

    def enqueue(self,project_id,ref=None,key=None):
        if not isinstance(key,str) or not KEY.fullmatch(key):raise ValueError("Idempotency key required.")
        key=hashlib.sha256(key.encode()).hexdigest()
        project=self.registry.get(project_id);root=Path(project["root"]).resolve()
        ref=ref or revision(root)
        if not isinstance(ref,str) or not SHA.fullmatch(ref) or git(root,"cat-file","-t",ref).strip()!=b"commit":raise ValueError("Committed revision required.")
        digest=_root_digest(root)
        with self.state.transaction() as conn:
            existing=conn.execute("SELECT payload,digest FROM local_scan_jobs WHERE namespace=? AND request_key=?",(self.namespace,key)).fetchone()
            if existing:
                row=unpack(*existing)
                if (row["project_id"],row["revision"],row["root_digest"])!=(project_id,ref,digest):raise ValueError("Idempotency key is bound to another scan.")
                return _public(row)
            count=conn.execute("SELECT count(*) FROM local_scan_jobs WHERE namespace=? AND status IN ('queued','running')",(self.namespace,)).fetchone()[0]
            if count>=100:raise RuntimeError("Local scan queue is full.")
            row={"id":uuid4().hex,"project_id":project_id,"revision":ref,"root_digest":digest,"request_key":key,"status":"queued","created":self.clock(),"attempts":0,"cancel_requested":False}
            self._save(conn,row,"queued");return _public(row)

    def list(self,project_id=None):
        if project_id is not None:self.registry.get(project_id)
        with closing(self.state.connect()) as conn:
            rows=conn.execute("SELECT payload,digest FROM local_scan_jobs WHERE namespace=? ORDER BY created DESC,id DESC LIMIT 100",(self.namespace,)).fetchall()
            public=[]
            for packed in rows:
                row=unpack(*packed)
                if project_id is None or row["project_id"]==project_id:
                    public.append({k:v for k,v in _public(row).items() if k!="result"})
            return public

    def status(self,ident):
        with closing(self.state.connect()) as conn:return _public(self._get(conn,ident))

    def cancel(self,ident):
        with self.state.transaction() as conn:
            row=self._get(conn,ident)
            if row["status"] not in {"queued","running"}:return _public(row)
            row["cancel_requested"]=True
            if row["status"]=="queued":
                row.update(status="blocked",error="Cancelled before execution.")
            self._save(conn,row,"cancel_requested")
            return _public(row)

    def claim(self,lease_seconds=120):
        if type(lease_seconds) is not int or not 1<=lease_seconds<=3600:raise ValueError("Invalid lease interval.")
        now=self.clock()
        pid=os.getpid();identity=inspect_owner(pid)[1]
        with self.state.transaction() as conn:
            active=conn.execute("SELECT payload,digest FROM local_scan_jobs WHERE namespace=? AND status='running'",(self.namespace,)).fetchone()
            if active:
                row=unpack(*active)
                if row["lease_until"]>now or not owner_gone(row["owner_pid"],row.get("owner_identity")):return None
                # A live/unknown owner is never replayed, even after lease expiry.
                conn.execute("DELETE FROM operations WHERE namespace=? AND owner=?",(self.namespace,row["lease"]))
                row["status"]="blocked" if row["cancel_requested"] or row["attempts"]>=3 else "queued"
                if row["status"]=="blocked":row["error"]="Cancelled or retry budget exhausted after owner exit."
                for field in ("lease","lease_until","owner_pid","owner_identity"):row.pop(field,None)
                self._save(conn,row,"recovered")
            operation=conn.execute("SELECT pid,owner_identity FROM operations WHERE namespace=?",(self.namespace,)).fetchone()
            if operation and owner_gone(*operation):
                conn.execute("DELETE FROM operations WHERE namespace=?",(self.namespace,))
                operation=None
            if operation or conn.execute("SELECT 1 FROM runs WHERE namespace=? AND status='running'",(self.namespace,)).fetchone():return None
            selected=conn.execute("SELECT payload,digest FROM local_scan_jobs WHERE namespace=? AND status='queued' ORDER BY created,id LIMIT 1",(self.namespace,)).fetchone()
            if not selected:return None
            row=unpack(*selected);token=uuid4().hex
            row.update(status="running",lease=token,lease_until=now+lease_seconds,owner_pid=pid,owner_identity=identity,attempts=row["attempts"]+1)
            conn.execute("INSERT INTO operations(namespace,owner,pid,owner_identity) VALUES(?,?,?,?)",(self.namespace,token,pid,identity))
            self._save(conn,row,"claimed")
            return row

    def renew(self,job,lease_seconds=120):
        if type(lease_seconds) is not int or not 1<=lease_seconds<=3600:raise ValueError("Invalid lease interval.")
        with self.state.transaction() as conn:
            row=self._get(conn,job["id"])
            if row["status"]!="running" or row.get("lease")!=job.get("lease") or row["lease_until"]<=self.clock():return False
            if not conn.execute("SELECT 1 FROM operations WHERE namespace=? AND owner=?",(self.namespace,row["lease"])).fetchone():return False
            row["lease_until"]=self.clock()+lease_seconds
            # Heartbeats update the payload digest but do not grow audit history.
            payload,digest=pack(row)
            conn.execute("UPDATE local_scan_jobs SET payload=?,digest=? WHERE namespace=? AND id=?",(payload,digest,self.namespace,row["id"]))
            return True

    def finish(self,job,result=None,error=None):
        with self.state.transaction() as conn:
            row=self._get(conn,job["id"])
            if row["status"]!="running" or row.get("lease")!=job.get("lease"):return False
            valid=row["lease_until"]>self.clock() and bool(conn.execute("SELECT 1 FROM operations WHERE namespace=? AND owner=?",(self.namespace,row["lease"])).fetchone())
            if not valid or row["cancel_requested"]:
                result=None;error="Lease expired or cancellation requested; result discarded."
            if result is not None and len(pack(result)[0].encode())>2*1024*1024:
                result=None;error="Local scan result exceeds evidence budget."
            row.update(status="scanned" if result is not None and error is None else "blocked",finished=self.clock(),result=result,error=error)
            conn.execute("DELETE FROM operations WHERE namespace=? AND owner=?",(self.namespace,row["lease"]))
            for field in ("lease","lease_until","owner_pid","owner_identity"):row.pop(field,None)
            self._save(conn,row,"finished")
            return valid

    def work_once(self):
        job=self.claim()
        if job is None:return {"status":"idle"}
        stop=threading.Event()
        def heartbeat():
            while not stop.wait(30):
                try:
                    if not self.renew(job):return
                except Exception:return
        thread=threading.Thread(target=heartbeat,daemon=True);thread.start()
        try:
            project=self.registry.get(job["project_id"]);root=Path(project["root"]).resolve()
            if _root_digest(root)!=job["root_digest"]:raise ValueError("Registered root changed.")
            result=inventory(root,job["revision"])
            self.finish(job,result=result)
        except Exception:
            self.finish(job,error="Committed source scan unavailable.")
        finally:
            stop.set();thread.join(timeout=6)
        return self.status(job["id"])
