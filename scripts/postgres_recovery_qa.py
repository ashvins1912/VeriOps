"""Synthetic PostgreSQL logical backup/restore across two isolated containers."""
import ast
import hashlib
import json
from pathlib import Path
import subprocess
import time
from uuid import uuid4

def docker(*args,input=None,timeout=90):
    result=subprocess.run(["docker","--host",local_endpoint(),*args],input=input,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=True)
    return result.stdout

def local_endpoint():
    result=subprocess.run(["docker","context","inspect","--format","{{.Endpoints.docker.Host}}"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,check=True)
    endpoint=result.stdout.decode().strip()
    if not endpoint.startswith("unix:///") or any(x.isspace() for x in endpoint):raise ValueError("Local Unix Docker socket required.")
    return endpoint

def ready(name):
    for _ in range(60):
        try:
            docker("exec","-u","postgres",name,"sh","-c",'[ "$(cat /proc/1/comm)" = postgres ] && pg_isready -U postgres -d veriops_qa',timeout=5)
            return
        except (subprocess.SubprocessError,OSError):time.sleep(.5)
    raise RuntimeError("Synthetic PostgreSQL did not become ready.")

def sql(name,text):
    try:
        return docker("exec","-i","-u","postgres",name,"psql","-X","-v","ON_ERROR_STOP=1","-Atq","-d","veriops_qa",input=text.encode())
    except subprocess.CalledProcessError as exc:
        raise RuntimeError("Synthetic SQL failed: "+(exc.stderr or b"").decode("utf-8","replace")[:2000]) from exc

def schema():
    module=ast.parse((Path(__file__).resolve().parents[1]/"src/veriops/enterprise.py").read_text())
    for node in module.body:
        if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="SCHEMA" for t in node.targets):
            return ast.literal_eval(node.value)
    raise ValueError("Enterprise schema missing.")

def run():
    image=docker("image","inspect","--format","{{.Id}}","postgres:16").decode().strip()
    if not image.startswith("sha256:"):raise ValueError("Reviewed local fixture image required.")
    names=["veriops-recovery-"+uuid4().hex for _ in range(2)]
    started=time.monotonic()
    try:
        for name in names:
            docker("run","-d","--rm","--name",name,"--pull","never","--network","none","--memory","512m","--pids-limit","128","-e","POSTGRES_HOST_AUTH_METHOD=trust","-e","POSTGRES_DB=veriops_qa",image,"-c","listen_addresses=")
            ready(name)
        source,target=names
        sql(source,schema())
        sql(source,"""INSERT INTO tenants(id) VALUES ('fixture');
        INSERT INTO projects(id,tenant_id,name,root,revision) VALUES ('p','fixture','fixture','/synthetic','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
        INSERT INTO runs(id,tenant_id,project_id,revision,trigger,request_key,fingerprint,status,result) VALUES
        ('r','fixture','p','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','fixture','k','f','scanned','{"synthetic":true}');
        INSERT INTO audit_events(tenant_id,actor,action,subject) VALUES ('fixture','fixture','run.scanned','r');""")
        query="""SELECT json_build_object('tenants',(SELECT count(*) FROM tenants),
        'projects',(SELECT count(*) FROM projects),'runs',(SELECT count(*) FROM runs),
        'events',(SELECT count(*) FROM audit_events),'result',(SELECT result FROM runs WHERE id='r'));"""
        before=json.loads(sql(source,query))
        # Include pending and abandoned leases in a second snapshot scenario,
        # after the original single-row restore check is complete.
        snapshot=docker("exec","-u","postgres",source,"pg_dump","-Fc","--no-owner","--no-acl","-d","veriops_qa")
        if not snapshot or len(snapshot)>16*1024*1024:raise ValueError("Synthetic backup exceeds budget.")
        restore_start=time.monotonic()
        docker("exec","-i","-u","postgres",target,"pg_restore","--exit-on-error","--no-owner","--no-acl","-d","veriops_qa",input=snapshot)
        after=json.loads(sql(target,query))
        if before!=after or after!={"tenants":1,"projects":1,"runs":1,"events":1,"result":{"synthetic":True}}:raise ValueError("Restored fixture mismatch.")
        # Check a restored FK is enforced, not just row counts.
        sql(target,"""DO $$ BEGIN
        BEGIN INSERT INTO runs(id,tenant_id,project_id,revision,trigger,request_key,fingerprint,status)
        VALUES ('bad','fixture','missing','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','fixture','bad','f','queued');
        RAISE EXCEPTION 'Foreign key was not restored';
        EXCEPTION WHEN foreign_key_violation THEN NULL; END; END $$;""")
        # Restored idempotency and status constraints must also reject invalid rows.
        sql(target,"""DO $$ BEGIN
        BEGIN INSERT INTO runs(id,tenant_id,project_id,revision,trigger,request_key,fingerprint,status)
        VALUES ('duplicate','fixture','p','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','fixture','k','f','queued');
        RAISE EXCEPTION 'Idempotency constraint was not restored';
        EXCEPTION WHEN unique_violation THEN NULL; END;
        BEGIN UPDATE runs SET status='invalid' WHERE id='r';
        RAISE EXCEPTION 'Status constraint was not restored';
        EXCEPTION WHEN check_violation THEN NULL; END; END $$;""")
        if json.loads(sql(target,query))!=before:raise ValueError("Failed writes changed restored fixture.")
        restore_seconds=round(time.monotonic()-restore_start,3)
        # A separate source snapshot includes interrupted work, preserving
        # queued state, lease identity and retry metadata across restoration.
        sql(source,"""INSERT INTO runs(id,tenant_id,project_id,revision,trigger,request_key,fingerprint,status,attempts,lease,lease_until)
        VALUES ('pending','fixture','p','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','fixture','pending-key','f2','queued',0,NULL,NULL),
        ('abandoned','fixture','p','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','fixture','abandoned-key','f3','running',1,'stale-lease',now()-interval '1 minute');""")
        state_query="""SELECT json_agg(json_build_object('id',id,'status',status,'attempts',attempts,'lease',lease,'lease_until',lease_until,'request_key',request_key) ORDER BY id) FROM runs;"""
        expected_state=json.loads(sql(source,state_query))
        interrupted=docker("exec","-u","postgres",source,"pg_dump","-Fc","--no-owner","--no-acl","-d","veriops_qa")
        if not interrupted or len(interrupted)>16*1024*1024:raise ValueError("Interrupted-work backup exceeds budget.")
        second_start=time.monotonic()
        # The target is an isolated disposable QA database, never a live service.
        docker("exec","-i","-u","postgres",target,"pg_restore","--clean","--if-exists","--exit-on-error","--no-owner","--no-acl","-d","veriops_qa",input=interrupted)
        if json.loads(sql(target,state_query))!=expected_state:raise ValueError("Interrupted-work restore mismatch.")
        expired=sql(target,"SELECT count(*) FROM runs WHERE id='abandoned' AND status='running' AND attempts=1 AND lease='stale-lease' AND lease_until<=now();").decode().strip()
        if expired!="1":raise ValueError("Restored abandoned lease not recoverable.")
        interrupted_restore_seconds=round(time.monotonic()-second_start,3)
        return {"interrupted_work_preserved":True,"restored_pending_jobs":1,"restored_expired_leases":1,"interrupted_snapshot_sha256":hashlib.sha256(interrupted).hexdigest(),"interrupted_restore_seconds":interrupted_restore_seconds,"constraint_checks":["foreign_key","idempotency_unique","status_check"],"passed":True,"snapshot_sha256":hashlib.sha256(snapshot).hexdigest(),"rows":after,"restore_seconds":restore_seconds,"total_seconds":round(time.monotonic()-started,3),"scope":"Synthetic isolated PostgreSQL schema/row/FK/idempotency/status logical restore; no production roles, ACLs, artifacts, PITR, RPO or HA certification."}
    finally:
        for name in names:
            try:docker("rm","-f","-v",name,timeout=15)
            except (subprocess.SubprocessError,OSError):pass

if __name__=="__main__":
    print(json.dumps(run(),indent=2))
