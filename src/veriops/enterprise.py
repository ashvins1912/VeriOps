"""Tenant-scoped, read-only enterprise control plane. No seeded data or implicit credentials."""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
import threading
from contextlib import contextmanager,asynccontextmanager
from psycopg import sql
from uuid import uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from fastapi import FastAPI, Header, HTTPException, Request, Depends
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field
from typing import Annotated

from .projects import inventory, revision, git
from .security import redact_data
from .enterprise_ingress import IngressLimits
from .telemetry import RequestMetrics
from .tracing import configured_trace,mark_http

SHA = re.compile(r"[0-9a-f]{40}")
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
KEY = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
ROLES={"admin","qa","operator","viewer"}
CAPABILITIES={"admin":["read","scan","candidate","cancel","import","manage_keys","qa_lab"],"qa":["read","scan","candidate","cancel","qa_lab"],"operator":["read","scan","candidate","cancel","qa_lab"],"viewer":["read"]}

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
 id TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS api_keys (
 digest TEXT PRIMARY KEY,
 tenant_id TEXT NOT NULL REFERENCES tenants(id),
 role TEXT NOT NULL CHECK(role IN ('viewer','operator','admin','qa')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE api_keys DROP CONSTRAINT IF EXISTS api_keys_role_check;
ALTER TABLE api_keys ADD CONSTRAINT api_keys_role_check CHECK(role IN ('viewer','operator','admin','qa'));
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS key_id TEXT NOT NULL DEFAULT gen_random_uuid()::text;
CREATE UNIQUE INDEX IF NOT EXISTS api_keys_public_id_idx ON api_keys(key_id);
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
CREATE TABLE IF NOT EXISTS projects (
 id TEXT PRIMARY KEY,
 tenant_id TEXT NOT NULL REFERENCES tenants(id),
 name TEXT NOT NULL,
 root TEXT NOT NULL,
 revision TEXT NOT NULL,
 repo_name TEXT,
 installation_id BIGINT,
 UNIQUE(tenant_id,id),
 UNIQUE(root),
 UNIQUE(installation_id,repo_name)
);
ALTER TABLE projects ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ;
CREATE TABLE IF NOT EXISTS runs (
 id TEXT PRIMARY KEY,
 tenant_id TEXT NOT NULL,
 project_id TEXT NOT NULL,
 revision TEXT NOT NULL,
 trigger TEXT NOT NULL,
 pr_number BIGINT,
 request_key TEXT NOT NULL,
 fingerprint TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('queued','running','scanned','blocked')),
 result JSONB,
 error TEXT,
 attempts INTEGER NOT NULL DEFAULT 0,
 lease TEXT,
 lease_until TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 finished_at TIMESTAMPTZ,
 FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,id),
 UNIQUE(tenant_id,request_key)
);
ALTER TABLE runs ADD COLUMN IF NOT EXISTS cancel_requested BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE runs ADD COLUMN IF NOT EXISTS traceparent TEXT;
ALTER TABLE runs ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'scan' CHECK(kind IN ('scan','candidate'));
ALTER TABLE runs ADD COLUMN IF NOT EXISTS approval_epoch TEXT;
ALTER TABLE runs DROP CONSTRAINT IF EXISTS runs_kind_check;
ALTER TABLE runs ADD CONSTRAINT runs_kind_check CHECK(kind IN ('scan','candidate','qa'));
ALTER TABLE runs ADD COLUMN IF NOT EXISTS operation TEXT;
ALTER TABLE runs ADD COLUMN IF NOT EXISTS qa_input JSONB;
CREATE TABLE IF NOT EXISTS candidate_approvals (
 tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, revision TEXT NOT NULL, image TEXT NOT NULL,
 approved_at TIMESTAMPTZ NOT NULL DEFAULT now(), epoch TEXT NOT NULL,
 PRIMARY KEY(tenant_id,project_id,revision),
 FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,id)
);
ALTER TABLE candidate_approvals ADD COLUMN IF NOT EXISTS epoch TEXT;
CREATE INDEX IF NOT EXISTS runs_queue_idx ON runs(status,created_at);
CREATE INDEX IF NOT EXISTS runs_active_tenant_idx ON runs(tenant_id,status,created_at) WHERE status IN ('queued','running');
CREATE INDEX IF NOT EXISTS runs_tenant_idx ON runs(tenant_id,created_at DESC);
CREATE INDEX IF NOT EXISTS runs_tenant_cursor_idx ON runs(tenant_id,created_at DESC,id DESC);
CREATE TABLE IF NOT EXISTS audit_events (
 id BIGSERIAL PRIMARY KEY,
 tenant_id TEXT NOT NULL REFERENCES tenants(id),
 actor TEXT NOT NULL,
 action TEXT NOT NULL,
 subject TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS events_tenant_idx ON audit_events(tenant_id,id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS runs_tenant_identity_idx ON runs(tenant_id,id);
CREATE TABLE IF NOT EXISTS workspaces (
 tenant_id TEXT NOT NULL REFERENCES tenants(id),id TEXT NOT NULL,name TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),version INTEGER NOT NULL DEFAULT 1,
 PRIMARY KEY(tenant_id,id)
);
CREATE TABLE IF NOT EXISTS workspace_projects (
 tenant_id TEXT NOT NULL,workspace_id TEXT NOT NULL,project_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,workspace_id,project_id),
 FOREIGN KEY(tenant_id,workspace_id) REFERENCES workspaces(tenant_id,id) ON DELETE CASCADE,
 FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,id)
);
CREATE TABLE IF NOT EXISTS finding_reviews (
 tenant_id TEXT NOT NULL,run_id TEXT NOT NULL,finding_index INTEGER NOT NULL CHECK(finding_index>=0),
 evidence_digest TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('open','in_review','remediation_planned','verification_required','false_positive','accepted_risk')),
 note TEXT NOT NULL,reviewer TEXT NOT NULL,version INTEGER NOT NULL CHECK(version>=1),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,run_id,finding_index),
 FOREIGN KEY(tenant_id,run_id) REFERENCES runs(tenant_id,id)
);
"""

class NotFound(ValueError):
    pass

class Conflict(ValueError):
    pass

def digest(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def require_sha(value):
    if not isinstance(value,str) or not SHA.fullmatch(value):
        raise ValueError("A full lowercase commit SHA is required.")
    return value

def candidate_image():
    image=os.environ.get("VERIOPS_HEAL_SANDBOX_IMAGE","")
    return image if os.environ.get("VERIOPS_ENABLE_DISTRIBUTED_CANDIDATES")=="1" and re.fullmatch(r"sha256:[0-9a-f]{64}",image) else None

def public_run(row):
    public={k:v for k,v in row.items() if k not in {"tenant_id","request_key","fingerprint","lease","lease_until","traceparent","approval_epoch","qa_input"}}
    if row.get("kind")=="candidate" and isinstance(row.get("qa_input"),dict):
        scope=row["qa_input"]
        public["candidate_scope"]={k:scope[k] for k in ("source_run_id","finding_id","revision","file") if k in scope}
    if row.get("operation")=="deep-runtime" and isinstance(row.get("qa_input"),dict):public["runtime_plan_id"]=row["qa_input"]["plan_id"]
    if row.get("operation")=="deep-workspace" and isinstance(row.get("qa_input"),dict):
        scope=row["qa_input"]
        public["workspace_scope"]={k:scope[k] for k in ("workspace_id","version","revisions")}
    if row.get("kind")=="qa" and type(row.get("result")) is dict:
        stored=row["result"]
        if set(stored)=={"result","qa_validation"}:
            from .qa_results import verify
            try:
                verify(stored,operation=row["operation"],revision=None if row["operation"]=="deep-workspace" else row["revision"],project_id=row["project_id"])
                if row["operation"] in {"deep-runtime","reviewed-command"} and stored["result"]["plan_sha256"]!=row["qa_input"]["plan_id"]:raise ValueError("Runtime plan mismatch.")
                if row["operation"]=="deep-workspace":
                    scope=row["qa_input"]
                    if stored["result"]["revisions"]!=scope["revisions"] or stored["result"]["workspace_id"]!=scope["workspace_id"] or stored["result"]["workspace_version"]!=scope["version"]:raise ValueError("Workspace scope mismatch.")
                public.update(stored)
            except (ValueError,TypeError,KeyError,RecursionError):
                public.update(result=None,qa_validation={"validation_status":"INVALID_EVIDENCE","production_approved":False},error="Stored QA evidence failed integrity validation.")
        else:
            public["qa_validation"]={"validation_status":"LEGACY_UNVALIDATED","production_approved":False}
    return public

class Store:
    def __init__(self, dsn, repository_root=None, tenant_dsn=None, oidc=None, tracing=None, auth_dsn=None):
        if not dsn:
            raise ValueError("VERIOPS_DATABASE_URL is required.")
        self.dsn=dsn
        self.tenant_dsn=tenant_dsn
        self.auth_dsn=auth_dsn
        from .oidc_auth import configured_verifier
        self.oidc=oidc if oidc is not None else configured_verifier()
        self.tracing=tracing if tracing is not None else configured_trace('veriops-enterprise')
        self.repository_root=Path(repository_root).resolve() if repository_root else None
        self.production=os.environ.get('VERIOPS_PRODUCTION_MODE')=='1'

    def connect(self):
        return psycopg.connect(self.dsn,row_factory=dict_row,connect_timeout=5)

    @contextmanager
    def auth_connection(self):
        if not self.auth_dsn:
            if self.production:raise RuntimeError("Production requires a dedicated authentication DSN.")
            with self.connect() as conn:
                yield conn
            return
        with psycopg.connect(self.auth_dsn,row_factory=dict_row,connect_timeout=5) as conn:
            conn.read_only=True
            yield conn

    def initialize_auth_role(self,role):
        """Migration-time grant for an existing dedicated read-only login."""
        if not isinstance(role,str) or not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}",role):raise ValueError("Invalid authentication database role.")
        with self.connect() as conn:
            info=conn.execute("SELECT rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolreplication FROM pg_roles WHERE rolname=%s",(role,)).fetchone()
            if not info or any(info.values()):raise ValueError("Dedicated non-privileged authentication role required.")
            for table in ("tenants","api_keys","projects","runs","audit_events","candidate_approvals","finding_reviews","workspaces","workspace_projects"):
                if conn.execute("SELECT pg_has_role(%s,relowner,'MEMBER') AS owner FROM pg_class WHERE oid=%s::regclass",(role,table)).fetchone()["owner"]:
                    raise ValueError("Authentication role must not own application tables.")
            conn.execute(sql.SQL("GRANT SELECT ON tenants,api_keys TO {}").format(sql.Identifier(role)))

    @staticmethod
    def validate_dedicated_login(conn,label):
        # A dedicated service login must not be able to switch into another
        # role, inherit elevated privileges, or administer its database.
        row=conn.execute("""SELECT r.rolsuper,r.rolbypassrls,r.rolcreaterole,r.rolcreatedb,r.rolreplication,
            current_user<>session_user AS switched,
            EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid) AS member,
            EXISTS(SELECT 1 FROM pg_database d WHERE d.datname=current_database() AND d.datdba=r.oid) AS owner
            FROM pg_roles r WHERE r.rolname=current_user""").fetchone()
        if not row or any(row.values()):
            raise RuntimeError(label+" requires a dedicated non-privileged database login without role memberships.")

    def validate_auth_role(self):
        if not self.auth_dsn:raise RuntimeError("Production requires a dedicated authentication DSN.")
        with self.auth_connection() as conn:
            self.validate_dedicated_login(conn,"Authentication role")
            for table in ("tenants","api_keys","projects","runs","audit_events","candidate_approvals","finding_reviews","workspaces","workspace_projects"):
                row=conn.execute("""SELECT pg_has_role(relowner,'MEMBER') AS owner,
                    has_table_privilege(current_user,oid,'SELECT') AS readable,
                    has_any_column_privilege(current_user,oid,'SELECT') AS column_readable,
                    has_any_column_privilege(current_user,oid,'INSERT,UPDATE,REFERENCES') OR
                    has_table_privilege(current_user,oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AS writable
                    FROM pg_class WHERE oid=%s::regclass""",(table,)).fetchone()
                allowed=table in {"tenants","api_keys"}
                if row["owner"] or row["writable"] or (allowed and not row["readable"]) or (not allowed and (row["readable"] or row["column_readable"])):
                    raise RuntimeError("Authentication role grants exceed or do not meet lookup scope.")
            conn.execute("SELECT tenant_id,role,key_id,expires_at FROM api_keys LIMIT 0")
            conn.execute("SELECT id FROM tenants LIMIT 0")

    @contextmanager
    def tenant_connection(self,tenant):
        if not self.tenant_dsn:
            with self.connect() as conn:
                yield conn
            return
        with psycopg.connect(self.tenant_dsn,row_factory=dict_row,connect_timeout=5) as conn:
            conn.execute("SELECT set_config('veriops.tenant_id',%s,true)",(tenant,))
            for table in ("projects","runs","audit_events","candidate_approvals","finding_reviews","workspaces","workspace_projects"):
                if not conn.execute("SELECT row_security_active(%s::regclass) AS active",(table,)).fetchone()["active"]:
                    raise RuntimeError("Tenant role must be subject to row-level security.")
            yield conn

    def initialize_rls(self,role):
        """Operator migration; role must already exist and be dedicated to tenant API."""
        if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}",role):raise ValueError("Invalid tenant database role.")
        with self.connect() as conn:
            info=conn.execute("SELECT rolsuper,rolbypassrls,rolcreaterole FROM pg_roles WHERE rolname=%s",(role,)).fetchone()
            if not info or any(info.values()):raise ValueError("Dedicated non-privileged role required.")
            for table in ("projects","runs","audit_events","candidate_approvals","finding_reviews","workspaces","workspace_projects"):
                owner=conn.execute("SELECT pg_has_role(%s,relowner,'MEMBER') AS owner FROM pg_class WHERE oid=%s::regclass",(role,table)).fetchone()
                if owner["owner"]:raise ValueError("Tenant role must not own protected tables.")
                ident=sql.Identifier(table)
                conn.execute(sql.SQL("ALTER TABLE {} ENABLE ROW LEVEL SECURITY").format(ident))
                for policy in ("veriops_tenant_scope","veriops_tenant_guard"):
                    conn.execute(sql.SQL("DROP POLICY IF EXISTS {} ON {}").format(sql.Identifier(policy),ident))
                    mode=sql.SQL("RESTRICTIVE") if policy.endswith("guard") else sql.SQL("PERMISSIVE")
                    conn.execute(sql.SQL("CREATE POLICY {} ON {} AS {} TO {} USING (tenant_id = current_setting('veriops.tenant_id',true)) WITH CHECK (tenant_id = current_setting('veriops.tenant_id',true))").format(sql.Identifier(policy),ident,mode,sql.Identifier(role)))
            conn.execute(sql.SQL("GRANT SELECT ON projects,runs,audit_events,candidate_approvals,finding_reviews,workspaces,workspace_projects TO {}").format(sql.Identifier(role)))
            conn.execute(sql.SQL("GRANT INSERT ON runs,audit_events,finding_reviews,workspaces,workspace_projects TO {}").format(sql.Identifier(role)))
            conn.execute(sql.SQL("GRANT UPDATE(status,error,finished_at,cancel_requested) ON runs TO {}").format(sql.Identifier(role)))
            conn.execute(sql.SQL("GRANT UPDATE(name,revision,archived_at) ON projects TO {}").format(sql.Identifier(role)))
            conn.execute(sql.SQL("GRANT UPDATE(state,note,reviewer,version,updated_at) ON finding_reviews TO {}").format(sql.Identifier(role)))
            conn.execute(sql.SQL("GRANT UPDATE(name,version) ON workspaces TO {}").format(sql.Identifier(role)))
            conn.execute(sql.SQL("GRANT DELETE ON workspace_projects,workspaces TO {}").format(sql.Identifier(role)))
            conn.execute(sql.SQL("GRANT USAGE ON SEQUENCE audit_events_id_seq TO {}").format(sql.Identifier(role)))

    def validate_production(self):
        if not self.production:return
        if not self.tenant_dsn or not self.repository_root:raise RuntimeError('Production requires a restricted tenant DSN and approved repository root.')
        if not self.repository_root.is_dir():raise RuntimeError("Approved repository root is not provisioned.")
        with self.tenant_connection('__startup_probe__') as conn:
            self.validate_dedicated_login(conn,"Tenant role")
            for table in ("tenants","api_keys"):
                access=conn.execute("""SELECT has_table_privilege(current_user,oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR
                    has_any_column_privilege(current_user,oid,'SELECT,INSERT,UPDATE,REFERENCES') AS allowed
                    FROM pg_class WHERE oid=%s::regclass""",(table,)).fetchone()
                if not access or access["allowed"]:
                    raise RuntimeError("Tenant role must not access authentication tables.")
            if conn.execute("SELECT count(*) AS n FROM projects").fetchone()['n']!=0:
                raise RuntimeError('Tenant scope startup probe failed.')
        self.validate_auth_role()

    def initialize(self):
        with self.connect() as conn:
            conn.execute(SCHEMA)

    @staticmethod
    def event(conn,tenant,actor,action,subject):
        conn.execute("INSERT INTO audit_events(tenant_id,actor,action,subject) VALUES (%s,%s,%s,%s)",(tenant,actor,action,subject))

    def provision(self,tenant,role,token,actor='administrator',ttl_days=90):
        if not isinstance(tenant,str) or not KEY.fullmatch(tenant) or role not in ROLES or not isinstance(token,str) or len(token)<32 or len(token)>256 or not token.isascii():
            raise ValueError("Invalid tenant, role or token.")
        if type(ttl_days) is not int or not 1<=ttl_days<=365:raise ValueError('Credential lifetime must be 1–365 days.')
        with self.connect() as conn:
            conn.execute("INSERT INTO tenants(id) VALUES (%s) ON CONFLICT DO NOTHING",(tenant,))
            row=conn.execute("INSERT INTO api_keys(digest,tenant_id,role,expires_at) VALUES (%s,%s,%s,now()+(%s * interval '1 day')) RETURNING key_id",(digest(token),tenant,role,ttl_days)).fetchone()
            self.event(conn,tenant,actor,"key.created",row["key_id"])

    def revoke(self,tenant,token):
        with self.connect() as conn:
            row=conn.execute("DELETE FROM api_keys WHERE tenant_id=%s AND digest=%s RETURNING role",(tenant,digest(token))).fetchone()
            if row:
                self.event(conn,tenant,"administrator","key.revoked",row["role"])
            return bool(row)

    def authenticate(self,authorization):
        if not isinstance(authorization,str) or not authorization.startswith("Bearer "):
            return None
        token=authorization[7:]
        if not 32<=len(token)<=8192 or not token.isascii():return None
        if len(token)<=256:
            with self.auth_connection() as conn:
                existing=conn.execute("SELECT tenant_id,role,key_id FROM api_keys WHERE digest=%s AND (expires_at>now() OR (expires_at IS NULL AND NOT %s))",(digest(token),self.production)).fetchone()
            if existing:return {**existing,"actor":"key:"+existing["key_id"]}
        if self.oidc is not None and token.count(".")==2:
            mapped=self.oidc.verify(token)
            if mapped is not None:
                with self.auth_connection() as conn:
                    if conn.execute("SELECT 1 FROM tenants WHERE id=%s",(mapped["tenant_id"],)).fetchone():
                        return mapped
        return None

    def checked_root(self,root,tenant=None):
        # In production the registry is not a substitute for tenant-specific
        # filesystem placement. Recheck on every use, including worker claims.
        supplied=Path(root)
        root=supplied.resolve(strict=True)
        if self.repository_root and not root.is_relative_to(self.repository_root):
            raise ValueError("Repository must be inside the configured worker repository root.")
        if self.production:
            if not self.repository_root or not isinstance(tenant,str) or not KEY.fullmatch(tenant) or tenant in {".",".."}:
                raise ValueError("Approved tenant repository root required.")
            base=self.repository_root/tenant
            if not base.is_dir() or base.resolve()!=base or not root.is_relative_to(base) or root==base or supplied.absolute()!=root:
                raise ValueError("Repository must be a standalone checkout under the tenant directory.")
            if not (root/".git").is_dir() or (root/".git").resolve()!=root/".git":
                raise ValueError("Linked Git metadata is not allowed in production.")
            for relative in ("objects","objects/info","objects/pack","refs","HEAD","config","packed-refs","shallow"):
                metadata=root/".git"/relative
                if metadata.is_symlink():
                    raise ValueError("Linked Git metadata is not allowed in production.")
            for relative in ("commondir","objects/info/alternates","objects/info/http-alternates"):
                if (root/".git"/relative).exists() or (root/".git"/relative).is_symlink():
                    raise ValueError("External Git object stores are not allowed in production.")
        return root

    def import_project(self,tenant,name,relative,actor="administrator"):
        # Only operator-provisioned tenant directories, never arbitrary host paths or network URLs.
        if not self.repository_root:raise Conflict("Set VERIOPS_REPOSITORY_ROOT before importing.")
        if not KEY.fullmatch(tenant) or tenant in {".",".."}:raise ValueError("Invalid tenant.")
        if not isinstance(relative,str) or not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*",relative) or any(x in {".",".."} for x in relative.split("/")):
            raise ValueError("Use a relative checkout path under your tenant directory.")
        base=self.repository_root/tenant
        if not base.is_dir() or base.is_symlink() or base.resolve()!=base:raise Conflict("Tenant repository directory is not provisioned.")
        path=base
        for part in relative.split("/"):
            path=path/part
            if path.is_symlink():raise ValueError("Linked checkout paths are not allowed.")
        if not path.is_dir() or not path.resolve().is_relative_to(base):raise ValueError("Checkout not found in tenant directory.")
        # Refuse linked worktrees and external .git pointers for browser imports.
        if not (path/".git").is_dir() or (path/".git").is_symlink():raise ValueError("A standalone Git checkout is required.")
        try:
            ident=self.register(tenant,name,path,actor=actor)
        except psycopg.errors.UniqueViolation:
            raise Conflict("Checkout is already registered.") from None
        except (OSError,subprocess.SubprocessError,RuntimeError):
            raise ValueError("Checkout is not a readable Git repository.") from None
        return next(p for p in self.projects(tenant) if p["id"]==ident)

    def import_remote(self,tenant,name,url,branch,token=None,actor="administrator"):
        """Read-only shallow branch import via the existing pinned-origin connector."""
        import tempfile
        import shutil
        from .git_connector import validate_remote,validate_branch,public_ip,checkout_ref,GitFailure
        if os.environ.get("VERIOPS_ENTERPRISE_REMOTE_IMPORT")!="1" or not self.repository_root:
            raise Conflict("Remote import is not enabled.")
        if not KEY.fullmatch(tenant) or tenant in {".",".."}:raise ValueError("Invalid tenant.")
        if not isinstance(name,str) or not 1<=len(name.strip())<=120:raise ValueError("Project name required.")
        selected=validate_branch(branch)
        if not selected:raise ValueError("Enter an explicit branch.")
        from urllib.parse import urlsplit
        parsed=urlsplit(url)
        if parsed.scheme!="https" or parsed.hostname not in {"github.com","gitlab.com","bitbucket.org"} or parsed.port not in (None,443):
            raise ValueError("Enterprise import requires a supported public HTTPS Git origin.")
        remote=validate_remote(url)
        if remote.scheme!="https" or remote.port!=443 or remote.host not in {"github.com","gitlab.com","bitbucket.org"} or not all(public_ip(ip) for ip in remote.addresses):
            raise ValueError("Enterprise import requires a supported public HTTPS Git origin.")
        base=self.repository_root/tenant
        if not base.is_dir() or base.is_symlink() or base.resolve()!=base:raise Conflict("Tenant repository directory is not provisioned.")
        # The advisory lock bounds simultaneous remote clones across API processes.
        with self.connect() as conn:
            if not conn.execute("SELECT pg_try_advisory_xact_lock(1283261003,1) AS acquired").fetchone()["acquired"]:
                raise Conflict("Another remote import is active; retry later.")
            with tempfile.TemporaryDirectory(prefix=".remote-",dir=base) as temp:
                staging=Path(temp)/"checkout"
                try:
                    _,ref,_=checkout_ref(remote,staging,"branch",selected,"shallow",token,None)
                    target=base/("import-"+uuid4().hex)
                    staging.rename(target)
                    try:ident=self.register(tenant,name,target,actor=actor)
                    except BaseException:
                        shutil.rmtree(target)
                        raise
                except GitFailure:raise ValueError("Remote import failed; check branch, access and connectivity.") from None
        return next(p for p in self.projects(tenant) if p["id"]==ident)

    def qa_lab(self,tenant,project,ref,operation,base=None,spec=None,actor="qa-lab"):
        from .enterprise_lab import run
        ref=require_sha(ref)
        with self.tenant_connection(tenant) as conn:
            row=conn.execute("SELECT root,archived_at FROM projects WHERE tenant_id=%s AND id=%s",(tenant,project)).fetchone()
        if not row:raise NotFound("Project not found.")
        if row["archived_at"] is not None:raise Conflict("Restore the project before running analysis.")
        root=self.checked_root(row["root"],tenant)
        # Cross-process admission cap; no network or arbitrary target execution.
        with self.connect() as conn:
            if not conn.execute("SELECT pg_try_advisory_xact_lock(1283261004,1) AS acquired").fetchone()["acquired"]:
                raise Conflict("Another QA analysis is active; retry later.")
            from .qa_results import seal
            envelope=seal(operation,run(root,ref,operation,base,spec),expected_revision=ref,project_id=project)
            if len(json.dumps(envelope).encode())>4*1024*1024:raise ValueError("QA evidence exceeds export budget.")
            self.event(conn,tenant,actor,"analysis."+operation,project)
            return {"project_id":project,"revision":ref,"operation":operation,**envelope}

    def list_keys(self,tenant):
        with self.connect() as conn:
            return conn.execute("SELECT key_id,role,created_at,expires_at FROM api_keys WHERE tenant_id=%s ORDER BY created_at,key_id",(tenant,)).fetchall()

    def issue_key(self,tenant,role,actor="administrator",ttl_days=90):
        if role not in {"qa","operator","viewer"}:raise ValueError("Only CLI administrators can provision admin keys.")
        token=secrets.token_urlsafe(40)
        self.provision(tenant,role,token,actor=actor,ttl_days=ttl_days)
        return {"token":token,"role":role,"ttl_days":ttl_days}

    def revoke_key_id(self,tenant,key_id,actor="administrator"):
        with self.connect() as conn:
            row=conn.execute("DELETE FROM api_keys WHERE tenant_id=%s AND key_id=%s AND role<>'admin' RETURNING role",(tenant,key_id)).fetchone()
            if not row:raise NotFound("Revocable credential not found.")
            self.event(conn,tenant,actor,"key.revoked",key_id)
        return {"revoked":True}

    def approval_status(self,tenant,project,ref):
        ref=require_sha(ref)
        with self.tenant_connection(tenant) as conn:
            if not conn.execute("SELECT 1 FROM projects WHERE tenant_id=%s AND id=%s",(tenant,project)).fetchone():raise NotFound("Project not found.")
            row=conn.execute("SELECT image FROM candidate_approvals WHERE tenant_id=%s AND project_id=%s AND revision=%s",(tenant,project,ref)).fetchone()
        image=candidate_image()
        return {"enabled":bool(image),"approved":bool(image and row and row["image"]==image)}

    def register(self,tenant,name,root,repo_name=None,installation_id=None,actor="administrator"):
        if not isinstance(name,str) or not 1<=len(name.strip())<=120:
            raise ValueError("Project name required.")
        if bool(repo_name)!=bool(installation_id) or (repo_name and not REPO.fullmatch(repo_name)) or (installation_id and (type(installation_id) is not int or installation_id<1)):
            raise ValueError("A GitHub repository and positive installation ID must be configured together.")
        root=self.checked_root(root,tenant)
        if Path(git(root,"rev-parse","--show-toplevel").decode().strip()).resolve()!=root:
            raise ValueError("Register the actual Git repository root.")
        ref=require_sha(revision(root))
        project=uuid4().hex
        with self.connect() as conn:
            if not conn.execute("SELECT 1 FROM tenants WHERE id=%s",(tenant,)).fetchone():
                raise NotFound("Tenant not found.")
            conn.execute("INSERT INTO projects(id,tenant_id,name,root,revision,repo_name,installation_id) VALUES (%s,%s,%s,%s,%s,%s,%s)",(project,tenant,name,str(root),ref,repo_name.lower() if repo_name else None,installation_id))
            self.event(conn,tenant,actor,"project.registered",project)
        return project

    def projects(self,tenant):
        with self.tenant_connection(tenant) as conn:
            return conn.execute("SELECT id,name,revision,repo_name,archived_at FROM projects WHERE tenant_id=%s ORDER BY name,id",(tenant,)).fetchall()

    def workspaces(self,tenant):
        with self.tenant_connection(tenant) as conn:
            return conn.execute("""SELECT w.id,w.name,w.version,w.created_at,
                COALESCE(array_agg(m.project_id ORDER BY m.project_id) FILTER (WHERE m.project_id IS NOT NULL),'{}') AS project_ids
                FROM workspaces w LEFT JOIN workspace_projects m ON m.tenant_id=w.tenant_id AND m.workspace_id=w.id
                WHERE w.tenant_id=%s GROUP BY w.tenant_id,w.id ORDER BY w.name,w.id""",(tenant,)).fetchall()

    def save_workspace(self,tenant,actor,name,project_ids,ident=None,version=0):
        if not isinstance(name,str) or not 1<=len(name.strip())<=120:raise ValueError("Workspace name required.")
        if not isinstance(project_ids,list) or not 1<=len(project_ids)<=50 or any(not isinstance(p,str) or not re.fullmatch(r"[a-f0-9]{32}",p) for p in project_ids) or len(set(project_ids))!=len(project_ids):
            raise ValueError("Select 1–50 unique projects.")
        if type(version) is not int or not 0<=version<2147483647:raise ValueError("Invalid workspace version.")
        with self.tenant_connection(tenant) as conn:
            conn.execute("SELECT pg_advisory_xact_lock(1283261002,hashtext(%s))",(tenant,))
            if conn.execute("SELECT count(*) AS n FROM projects WHERE tenant_id=%s AND id=ANY(%s)",(tenant,project_ids)).fetchone()["n"]!=len(project_ids):
                raise NotFound("Workspace project not found.")
            if ident is None:
                if version!=0:raise Conflict("New workspace requires version zero.")
                if conn.execute("SELECT count(*) AS n FROM workspaces WHERE tenant_id=%s",(tenant,)).fetchone()["n"]>=100:
                    raise Conflict("Tenant workspace capacity reached.")
                ident=uuid4().hex
                row=conn.execute("INSERT INTO workspaces(tenant_id,id,name) VALUES (%s,%s,%s) RETURNING id,name,version,created_at",(tenant,ident,name.strip())).fetchone()
                action="workspace.created"
            else:
                existing=conn.execute("SELECT version FROM workspaces WHERE tenant_id=%s AND id=%s FOR UPDATE",(tenant,ident)).fetchone()
                if not existing:raise NotFound("Workspace not found.")
                if existing["version"]!=version:raise Conflict("Workspace changed; reload before updating.")
                row=conn.execute("UPDATE workspaces SET name=%s,version=version+1 WHERE tenant_id=%s AND id=%s RETURNING id,name,version,created_at",(name.strip(),tenant,ident)).fetchone()
                conn.execute("DELETE FROM workspace_projects WHERE tenant_id=%s AND workspace_id=%s",(tenant,ident))
                action="workspace.updated"
            for project in sorted(project_ids):
                conn.execute("INSERT INTO workspace_projects(tenant_id,workspace_id,project_id) VALUES (%s,%s,%s)",(tenant,ident,project))
            self.event(conn,tenant,actor,action,ident)
            return {**row,"project_ids":sorted(project_ids)}

    def delete_workspace(self,tenant,actor,ident,version):
        with self.tenant_connection(tenant) as conn:
            row=conn.execute("SELECT version FROM workspaces WHERE tenant_id=%s AND id=%s FOR UPDATE",(tenant,ident)).fetchone()
            if not row:raise NotFound("Workspace not found.")
            if row["version"]!=version:raise Conflict("Workspace changed; reload before removing.")
            conn.execute("DELETE FROM workspaces WHERE tenant_id=%s AND id=%s",(tenant,ident))
            self.event(conn,tenant,actor,"workspace.removed",ident)
            return {"removed":True}

    def update_project(self,tenant,project,actor,name=None,archived=None,refresh=False):
        if name is not None and (not isinstance(name,str) or not 1<=len(name.strip())<=120):raise ValueError("Project name required.")
        if name is None and archived is None and not refresh:raise ValueError("Select a project change.")
        with self.tenant_connection(tenant) as conn:
            conn.execute("SELECT pg_advisory_xact_lock(1283261002,hashtext(%s))",(tenant,))
            row=conn.execute("SELECT id,name,revision,repo_name,root,archived_at FROM projects WHERE tenant_id=%s AND id=%s FOR UPDATE",(tenant,project)).fetchone()
            if not row:raise NotFound("Project not found.")
            if archived is True and conn.execute("SELECT 1 FROM runs WHERE tenant_id=%s AND project_id=%s AND status IN ('queued','running') LIMIT 1",(tenant,project)).fetchone():
                raise Conflict("Cancel or complete active runs before archiving.")
            if refresh and (archived is True or (row["archived_at"] is not None and archived is not False)):
                raise Conflict("Restore the project before refreshing its revision.")
            ref=require_sha(revision(self.checked_root(row["root"],tenant))) if refresh else row["revision"]
            updated=conn.execute("""UPDATE projects SET name=%s,revision=%s,archived_at=CASE WHEN %s THEN COALESCE(archived_at,now()) WHEN %s THEN NULL ELSE archived_at END
                WHERE tenant_id=%s AND id=%s RETURNING id,name,revision,repo_name,archived_at""",(name.strip() if name is not None else row["name"],ref,archived is True,archived is False,tenant,project)).fetchone()
            self.event(conn,tenant,actor,"project.archived" if archived is True else "project.restored" if archived is False else "project.refreshed" if refresh else "project.renamed",project)
            return updated

    def candidate_approval(self,tenant,project,ref,approve=True):
        """Local administrator only; never an API or model-granted authorization."""
        ref=require_sha(ref)
        with self.connect() as conn:
            row=conn.execute("SELECT root FROM projects WHERE tenant_id=%s AND id=%s",(tenant,project)).fetchone()
            if not row:raise NotFound("Project not found.")
            if approve:
                image=candidate_image()
                if image is None:raise ValueError("Enable reviewed candidate workers and configure a local image ID.")
                root=self.checked_root(row["root"],tenant)
                if git(root,"cat-file","-t",ref).strip()!=b"commit":raise ValueError("Missing approved commit.")
                conn.execute("""INSERT INTO candidate_approvals(tenant_id,project_id,revision,image,epoch)
                    VALUES (%s,%s,%s,%s,%s) ON CONFLICT(tenant_id,project_id,revision)
                    DO UPDATE SET image=excluded.image,epoch=excluded.epoch,approved_at=now()""",(tenant,project,ref,image,uuid4().hex))
            else:
                conn.execute("DELETE FROM candidate_approvals WHERE tenant_id=%s AND project_id=%s AND revision=%s",(tenant,project,ref))
            self.event(conn,tenant,"administrator","candidate.approved" if approve else "candidate.revoked",project)

    def approved_image(self,job,conn=None,lock=False):
        if conn is None:
            with self.connect() as db:return self.approved_image(job,db,lock)
        row=conn.execute("SELECT image FROM candidate_approvals WHERE tenant_id=%s AND project_id=%s AND revision=%s AND epoch=%s"+(" FOR SHARE" if lock else ""),(job["tenant_id"],job["project_id"],job["revision"],job.get("approval_epoch"))).fetchone()
        return row["image"] if row else None

    def workspace_selection(self,conn,tenant,inputs,*,require_current=False):
        """Revalidate server-registered tenant membership, not caller paths."""
        ident=inputs["workspace_id"];version=inputs["version"];refs=inputs["revisions"]
        group=conn.execute("SELECT version FROM workspaces WHERE tenant_id=%s AND id=%s FOR SHARE",(tenant,ident)).fetchone()
        if not group:raise NotFound("Workspace not found.")
        if group["version"]!=version:raise Conflict("Workspace changed; refresh before analysis.")
        rows=conn.execute("""SELECT p.id,p.root,p.revision,p.archived_at FROM workspace_projects m
            JOIN projects p ON p.tenant_id=m.tenant_id AND p.id=m.project_id
            WHERE m.tenant_id=%s AND m.workspace_id=%s ORDER BY p.id FOR SHARE OF p""",(tenant,ident)).fetchall()
        if not 1<=len(rows)<=16 or {r["id"] for r in rows}!=set(refs):raise Conflict("Select all 1–16 current workspace members.")
        if any(r["archived_at"] is not None for r in rows):raise Conflict("Restore archived workspace members before analysis.")
        if require_current and any(r["revision"]!=refs[r["id"]] for r in rows):raise Conflict("Registered revision changed; refresh workspace.")
        return [(r["id"],self.checked_root(r["root"],tenant),refs[r["id"]]) for r in rows]

    def workspace_sources(self,tenant,inputs):
        with self.tenant_connection(tenant) as conn:
            return self.workspace_selection(conn,tenant,inputs)

    def enqueue(self,tenant,project,ref,key,actor,trigger="manual",pr_number=None,kind="scan",operation=None,qa_input=None):
        if not KEY.fullmatch(key):
            raise ValueError("Invalid idempotency key.")
        ref=require_sha(ref)
        if kind not in {"scan","candidate","qa"}:raise ValueError("Unsupported run kind.")
        if kind=="qa" and operation=="deep-workspace":
            if type(qa_input) is not dict or set(qa_input)!={"workspace_id","version","revisions"}:raise ValueError("Explicit workspace version and revision set required.")
            refs=qa_input["revisions"]
            if type(qa_input["workspace_id"]) is not str or not re.fullmatch(r"[a-f0-9]{32}",qa_input["workspace_id"]) or type(qa_input["version"]) is not int or not 1<=qa_input["version"]<2147483647 or type(refs) is not dict or not 1<=len(refs)<=16 or not all(type(k) is str and re.fullmatch(r"[a-f0-9]{32}",k) and type(v) is str and SHA.fullmatch(v) for k,v in refs.items()):raise ValueError("Invalid workspace selection.")
            if project!=min(refs) or ref!=refs[project]:raise ValueError("Invalid workspace run anchor.")
        elif kind=="qa" and operation=="reviewed-command":
            if type(qa_input) is not dict or set(qa_input)!={"plan_id","confirm_reviewed"} or qa_input["confirm_reviewed"] is not True or type(qa_input["plan_id"]) is not str or not re.fullmatch(r"[a-f0-9]{64}",qa_input["plan_id"]):raise ValueError("Approved command plan and consent required.")
        elif kind=="qa" and operation=="deep-runtime":
            if type(qa_input) is not dict or set(qa_input)!={"plan_id","confirm_isolated"} or qa_input["confirm_isolated"] is not True or type(qa_input["plan_id"]) is not str or not re.fullmatch(r"[a-f0-9]{64}",qa_input["plan_id"]):raise ValueError("Reviewed runtime plan and explicit consent required.")
        elif kind=="qa":
            from .enterprise_lab import validate_inputs
            if not isinstance(qa_input,dict) or set(qa_input)!={"base","spec"}:raise ValueError("Invalid QA job input.")
            validate_inputs(operation,qa_input["base"],qa_input["spec"])
        elif kind=="candidate" and qa_input is not None:
            if operation is not None or type(qa_input) is not dict or set(qa_input)!={"source_run_id","finding_id","confirm_isolated"} or qa_input["confirm_isolated"] is not True or not all(type(qa_input[k]) is str and re.fullmatch(r"[a-f0-9]{"+("32" if k=="source_run_id" else "64")+r"}",qa_input[k]) for k in ("source_run_id","finding_id")):raise ValueError("Exact source run, finding and isolated execution consent required.")
        elif operation is not None or qa_input is not None:raise ValueError("Unexpected job inputs.")
        fingerprint=digest(json.dumps([project,ref,trigger,pr_number]+([kind] if kind!="scan" else [])+([operation,qa_input] if kind=="qa" else [qa_input] if kind=="candidate" and qa_input is not None else []),separators=(",",":"),sort_keys=True))
        with self.tenant_connection(tenant) as conn:
            # Tenant advisory lock avoids granting tenant roles access to the tenants table.
            conn.execute("SELECT pg_advisory_xact_lock(1283261002,hashtext(%s))",(tenant,))
            workspace_job=kind=="qa" and operation=="deep-workspace"
            if not workspace_job:
                registered=conn.execute("SELECT archived_at FROM projects WHERE tenant_id=%s AND id=%s",(tenant,project)).fetchone()
                if not registered:raise NotFound("Project not found.")
            existing=conn.execute("SELECT * FROM runs WHERE tenant_id=%s AND request_key=%s",(tenant,key)).fetchone()
            if existing:
                if existing["fingerprint"]!=fingerprint:raise Conflict("Idempotency key is bound to a different request.")
                return public_run(existing)
            if workspace_job:
                # Validate the tenant-owned group and entire member set before
                # interpreting the internal sorted storage anchor as a project.
                self.workspace_selection(conn,tenant,qa_input,require_current=True)
            elif registered["archived_at"] is not None:raise Conflict("Restore the project before queuing new runs.")
            if kind=="qa" and operation=="deep-runtime":
                from .runtime_plans import approved
                try:approved(project,qa_input["plan_id"],ref,tenant)
                except (ValueError,OSError):raise Conflict("Reviewed runtime approval unavailable.") from None
            if kind=="qa" and operation=="reviewed-command":
                from .reviewed_commands import approved
                try:approved(project,qa_input["plan_id"],ref,tenant)
                except (ValueError,OSError):raise Conflict("Reviewed command approval unavailable.") from None
            epoch=None
            if kind=="candidate":
                image=candidate_image()
                row=conn.execute("SELECT image,epoch FROM candidate_approvals WHERE tenant_id=%s AND project_id=%s AND revision=%s",(tenant,project,ref)).fetchone()
                if not image or not row or row["image"]!=image or not row["epoch"]:raise Conflict("Candidate execution requires administrator approval for this revision and image.")
                epoch=row["epoch"]
                if qa_input is not None:
                    selected=conn.execute("SELECT result,revision,project_id,kind,operation,status FROM runs WHERE tenant_id=%s AND id=%s",(tenant,qa_input["source_run_id"])).fetchone()
                    if not selected:raise NotFound("Source QA run not found.")
                    if selected["kind"]!="qa" or selected["operation"]!="deep-system" or selected["status"]!="scanned" or selected["revision"]!=ref or selected["project_id"]!=project:raise Conflict("Selected finding is not from completed QA evidence for this project and revision.")
                    from .candidate_selection import candidate_selection
                    try:scope=candidate_selection(selected["result"],project,ref,qa_input["finding_id"])
                    except (ValueError,TypeError,KeyError,RecursionError):raise Conflict("Selected candidate evidence is invalid or unavailable; rerun analysis.") from None
                    qa_input={**scope,"source_run_id":qa_input["source_run_id"]}
            cap=int(os.environ.get("VERIOPS_TENANT_PENDING_SCANS","200"))
            if not 1<=cap<=10000:raise ValueError("Tenant pending scan cap must be 1–10000.")
            if conn.execute("SELECT count(*) AS n FROM runs WHERE tenant_id=%s AND status IN ('queued','running')",(tenant,)).fetchone()["n"]>=cap:
                raise Conflict("Tenant scan queue capacity reached.")
            inserted=conn.execute(
                """INSERT INTO runs(id,tenant_id,project_id,revision,trigger,pr_number,request_key,fingerprint,status,traceparent,kind,approval_epoch,operation,qa_input)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'queued',%s,%s,%s,%s,%s)
                   ON CONFLICT(tenant_id,request_key) DO NOTHING RETURNING *""",
                (uuid4().hex,tenant,project,ref,trigger,pr_number,key,fingerprint,self.tracing.capture(),kind,epoch,operation,Jsonb(redact_data(qa_input)) if qa_input is not None else None)).fetchone()
            if inserted:
                self.event(conn,tenant,actor,"run.queued",inserted["id"])
                return public_run(inserted)
            existing=conn.execute("SELECT * FROM runs WHERE tenant_id=%s AND request_key=%s",(tenant,key)).fetchone()
            if existing["fingerprint"]!=fingerprint:
                raise Conflict("Idempotency key is bound to a different request.")
            return public_run(existing)

    def webhook(self,installation,repo,ref,delivery,pr_number):
        if type(installation) is not int or installation<1 or not isinstance(repo,str) or not REPO.fullmatch(repo) or type(pr_number) is not int or pr_number<1:
            raise ValueError("Invalid pull request event.")
        with self.connect() as conn:
            project=conn.execute("SELECT id,tenant_id FROM projects WHERE installation_id=%s AND repo_name=%s",(installation,repo.lower())).fetchone()
        if not project:
            raise NotFound("Repository installation is not registered.")
        return self.enqueue(project["tenant_id"],project["id"],ref,"github:"+delivery,"github","pull_request",pr_number)

    def runs(self,tenant):
        with self.tenant_connection(tenant) as conn:
            return [public_run(r) for r in conn.execute("SELECT id,tenant_id,project_id,revision,trigger,pr_number,status,error,attempts,created_at,finished_at,cancel_requested,kind,operation FROM runs WHERE tenant_id=%s ORDER BY created_at DESC,id DESC LIMIT 200",(tenant,)).fetchall()]

    def runs_page(self,tenant,limit=50,before=None,query="",status=""):
        if type(limit) is not int or not 1<=limit<=100:raise ValueError("Page size must be 1–100.")
        if len(query)>128 or status not in {"","queued","running","scanned","blocked"}:raise ValueError("Invalid run filter.")
        with self.tenant_connection(tenant) as conn:
            args=[tenant,query,query,status,status]
            clause=""
            if before:
                cursor=conn.execute("SELECT created_at,id FROM runs WHERE tenant_id=%s AND id=%s",(tenant,before)).fetchone()
                if not cursor:raise NotFound("Run cursor not found.")
                clause=" AND (r.created_at,r.id)<(%s,%s)"
                args.extend((cursor["created_at"],cursor["id"]))
            args.append(limit+1)
            rows=conn.execute("""SELECT r.id,r.tenant_id,r.project_id,r.revision,r.trigger,r.pr_number,r.status,r.error,r.attempts,r.created_at,r.finished_at,r.cancel_requested,r.kind,r.operation
                FROM runs r JOIN projects p ON p.id=r.project_id AND p.tenant_id=r.tenant_id
                WHERE r.tenant_id=%s AND (%s='' OR strpos(lower(concat_ws(' ',r.id,r.revision,r.kind,r.operation,p.name)),lower(%s))>0)
                AND (%s='' OR r.status=%s)"""+clause+" ORDER BY r.created_at DESC,r.id DESC LIMIT %s",args).fetchall()
        return {"items":[public_run(r) for r in rows[:limit]],"next_cursor":rows[limit-1]["id"] if len(rows)>limit else None}

    def events_page(self,tenant,limit=50,before=None):
        if type(limit) is not int or not 1<=limit<=100:raise ValueError("Page size must be 1–100.")
        if before is not None and (type(before) is not int or not 1<=before<=2**63-1):raise ValueError("Invalid event cursor.")
        with self.tenant_connection(tenant) as conn:
            rows=conn.execute("SELECT id,actor,action,subject,created_at FROM audit_events WHERE tenant_id=%s AND (%s::bigint IS NULL OR id<%s) ORDER BY id DESC LIMIT %s",(tenant,before,before,limit+1)).fetchall()
        return {"items":rows[:limit],"next_cursor":rows[limit-1]["id"] if len(rows)>limit else None}

    def run(self,tenant,run_id):
        with self.tenant_connection(tenant) as conn:
            row=conn.execute("SELECT * FROM runs WHERE tenant_id=%s AND id=%s",(tenant,run_id)).fetchone()
            if row is None:
                raise NotFound("Run not found.")
            return public_run(row)

    def finding_review(self,tenant,run_id,index,actor=None,state=None,note="",expected_version=None):
        if type(index) is not int or not 0<=index<100000:raise ValueError("Invalid finding index.")
        allowed={"open","in_review","remediation_planned","verification_required","false_positive","accepted_risk"}
        if state is not None and (state not in allowed or not isinstance(note,str) or len(note)>1000 or type(expected_version) is not int or not 0<=expected_version<2**31-1):
            raise ValueError("Invalid finding review.")
        with self.tenant_connection(tenant) as conn:
            # A review refers to an exact completed run and finding, not to
            # arbitrary client-supplied source or a release-policy exception.
            locked=" FOR UPDATE" if state is not None else ""
            row=conn.execute("""SELECT result->'findings'->%s::int AS finding FROM runs
                WHERE tenant_id=%s AND id=%s AND kind='scan' AND status='scanned'"""+locked,(index,tenant,run_id)).fetchone()
            if not row or not isinstance(row["finding"],dict):raise NotFound("Completed scan finding not found.")
            identity=digest(json.dumps(row["finding"],sort_keys=True,separators=(",",":")))
            current=conn.execute("""SELECT evidence_digest,state,note,reviewer,version,updated_at FROM finding_reviews
                WHERE tenant_id=%s AND run_id=%s AND finding_index=%s""",(tenant,run_id,index)).fetchone()
            if current and current["evidence_digest"]!=identity:raise Conflict("Finding evidence changed.")
            if state is None:
                return current or {"evidence_digest":identity,"state":"open","note":"","reviewer":None,"version":0,"updated_at":None}
            version=current["version"] if current else 0
            if expected_version!=version:raise Conflict("Review changed; reload before updating.")
            updated=conn.execute("""INSERT INTO finding_reviews(tenant_id,run_id,finding_index,evidence_digest,state,note,reviewer,version)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT(tenant_id,run_id,finding_index) DO UPDATE SET state=excluded.state,note=excluded.note,reviewer=excluded.reviewer,version=excluded.version,updated_at=now()
                RETURNING evidence_digest,state,note,reviewer,version,updated_at""",(tenant,run_id,index,identity,state,redact_data(note),actor,version+1)).fetchone()
            self.event(conn,tenant,actor,"finding.review."+state,run_id+":"+str(index))
            return updated

    def queue_metrics(self,tenant):
        # Only this authenticated tenant; no project, run or tenant labels.
        with self.tenant_connection(tenant) as conn:
            row=conn.execute("""SELECT
                count(*) FILTER (WHERE status='queued') AS queued,
                count(*) FILTER (WHERE status='running' AND lease_until>now()) AS running,
                count(*) FILTER (WHERE status='running' AND (lease_until IS NULL OR lease_until<=now())) AS expired,
                COALESCE(EXTRACT(EPOCH FROM now()-min(created_at) FILTER (WHERE status='queued')),0) AS oldest
                FROM runs WHERE tenant_id=%s AND status IN ('queued','running')""",(tenant,)).fetchone()
        return {"queued":int(row["queued"]),"running":int(row["running"]),"expired":int(row["expired"]),"oldest":max(0.,float(row["oldest"]))}

    def events(self,tenant):
        with self.tenant_connection(tenant) as conn:
            return conn.execute("SELECT id,actor,action,subject,created_at FROM audit_events WHERE tenant_id=%s ORDER BY id DESC LIMIT 200",(tenant,)).fetchall()

    def claim(self,lease_seconds=1800):
        if type(lease_seconds) is not int or not 1<=lease_seconds<=3600:raise ValueError("Invalid lease interval.")
        cap=int(os.environ.get("VERIOPS_TENANT_ACTIVE_SCANS","2"))
        if not 1<=cap<=8:raise ValueError("Tenant scan cap must be 1–8.")
        cluster=int(os.environ.get("VERIOPS_CLUSTER_ACTIVE_SCANS","32"))
        if not 1<=cluster<=256:raise ValueError("Cluster scan cap must be 1–256.")
        token=uuid4().hex
        with self.connect() as conn:
            # Serialize short admission transactions across worker processes. No lock during execution.
            conn.execute("SELECT pg_advisory_xact_lock(1283261001,1)")
            expired=conn.execute("""UPDATE runs SET status='blocked',error=CASE WHEN cancel_requested THEN 'Cancelled; worker lease expired.' ELSE 'Retry budget exhausted.' END,finished_at=now(),lease=NULL,lease_until=NULL,result=NULL
                WHERE status='running' AND (lease_until IS NULL OR lease_until<=now()) AND (cancel_requested OR attempts>=3) RETURNING tenant_id,id""").fetchall()
            for r in expired:
                self.event(conn,r["tenant_id"],"worker","run.blocked",r["id"])
            cluster_active=conn.execute("SELECT count(*) AS n FROM runs WHERE status='running' AND lease_until>now()").fetchone()["n"]
            if cluster_active>=cluster:return None
            candidate_cap=int(os.environ.get("VERIOPS_CLUSTER_ACTIVE_CANDIDATES","2"))
            if not 1<=candidate_cap<=16:raise ValueError("Candidate cap must be 1–16.")
            candidate_active=conn.execute("SELECT count(*) AS n FROM runs WHERE kind='candidate' AND status='running' AND lease_until>now()").fetchone()["n"]
            allow_candidate=bool(candidate_image()) and candidate_active<candidate_cap
            # Lock the tenant row while selecting its job. Concurrent workers
            # cannot simultaneously exceed the tenant's active lease budget.
            tenant=conn.execute("""SELECT t.id FROM tenants t
                WHERE EXISTS (SELECT 1 FROM runs r WHERE r.tenant_id=t.id
                    AND (r.kind IN ('scan','qa') OR %s) AND (r.status='queued' OR (r.status='running' AND (r.lease_until IS NULL OR r.lease_until<=now()) AND r.attempts<3 AND NOT r.cancel_requested)))
                AND (SELECT count(*) FROM runs r WHERE r.tenant_id=t.id AND r.status='running' AND r.lease_until>now())<%s
                ORDER BY (SELECT min(r.created_at) FROM runs r WHERE r.tenant_id=t.id
                    AND (r.kind IN ('scan','qa') OR %s) AND (r.status='queued' OR (r.status='running' AND (r.lease_until IS NULL OR r.lease_until<=now()) AND r.attempts<3 AND NOT r.cancel_requested))),t.id
                LIMIT 1 FOR UPDATE OF t SKIP LOCKED""",(allow_candidate,cap,allow_candidate)).fetchone()
            if not tenant:return None
            active=conn.execute("SELECT count(*) AS n FROM runs WHERE tenant_id=%s AND status='running' AND lease_until>now()",(tenant["id"],)).fetchone()["n"]
            if active>=cap:return None
            job=conn.execute("""WITH picked AS (
                    SELECT id FROM runs WHERE tenant_id=%s AND (kind IN ('scan','qa') OR %s) AND (status='queued' OR (status='running' AND (lease_until IS NULL OR lease_until<=now()) AND attempts<3 AND NOT cancel_requested))
                    ORDER BY created_at,id LIMIT 1 FOR UPDATE SKIP LOCKED
                ) UPDATE runs r SET status='running',attempts=r.attempts+1,lease=%s,lease_until=now()+(%s * interval '1 second')
                  FROM picked WHERE r.id=picked.id RETURNING r.*""",(tenant["id"],allow_candidate,token,lease_seconds)).fetchone()
            if not job:
                return None
            row=conn.execute("SELECT root FROM projects WHERE tenant_id=%s AND id=%s",(job["tenant_id"],job["project_id"])).fetchone()
            self.event(conn,job["tenant_id"],"worker","run.claimed",job["id"])
            return {**job,"root":row["root"]}

    def renew(self,job,lease_seconds=1800):
        if type(lease_seconds) is not int or not 1<=lease_seconds<=3600:raise ValueError("Invalid lease interval.")
        with self.connect() as conn:
            row=conn.execute("""UPDATE runs SET lease_until=now()+(%s * interval '1 second')
                WHERE id=%s AND tenant_id=%s AND status='running' AND lease=%s AND lease_until>now() RETURNING id""",
                (lease_seconds,job["id"],job["tenant_id"],job["lease"])).fetchone()
            return bool(row)

    def cancel_queued(self,tenant,run_id,actor):
        with self.tenant_connection(tenant) as conn:
            row=conn.execute("UPDATE runs SET status='blocked',error='Cancelled before execution.',finished_at=now(),cancel_requested=true WHERE tenant_id=%s AND id=%s AND status='queued' RETURNING id",(tenant,run_id)).fetchone()
            if not row:raise Conflict("Only a queued run can be cancelled.")
            self.event(conn,tenant,actor,"run.cancelled",run_id)
            return {"id":run_id,"status":"blocked"}

    def cancel(self,tenant,run_id,actor):
        """Request cancellation of a read-only scan without releasing a live lease."""
        with self.tenant_connection(tenant) as conn:
            row=conn.execute("SELECT status,cancel_requested FROM runs WHERE tenant_id=%s AND id=%s FOR UPDATE",(tenant,run_id)).fetchone()
            if row is None:raise NotFound("Run not found.")
            if row["status"]=="queued":
                conn.execute("UPDATE runs SET status='blocked',error='Cancelled before execution.',finished_at=now(),cancel_requested=true WHERE tenant_id=%s AND id=%s",(tenant,run_id))
                self.event(conn,tenant,actor,"run.cancelled",run_id)
                return {"id":run_id,"status":"blocked","cancel_requested":True}
            if row["status"]=="running":
                if not row["cancel_requested"]:
                    conn.execute("UPDATE runs SET cancel_requested=true WHERE tenant_id=%s AND id=%s",(tenant,run_id))
                    self.event(conn,tenant,actor,"run.cancel_requested",run_id)
                return {"id":run_id,"status":"running","cancel_requested":True}
            if row["status"]=="blocked" and row["cancel_requested"]:
                return {"id":run_id,"status":"blocked","cancel_requested":True}
            raise Conflict("Only an active scan can be cancelled.")

    def finish(self,job,result=None,error=None):
        state="scanned" if result is not None and error is None else "blocked"
        with self.connect() as conn:
            if job.get("operation")=="reviewed-command" and result is not None:
                from .reviewed_commands import approved
                try:approved(job["project_id"],job["qa_input"]["plan_id"],job["revision"],job["tenant_id"])
                except (ValueError,OSError):state="blocked";result=None;error="Reviewed command approval revoked; result discarded."
            if job.get("operation")=="deep-runtime" and result is not None:
                from .runtime_plans import approved
                try:approved(job["project_id"],job["qa_input"]["plan_id"],job["revision"],job["tenant_id"])
                except (ValueError,OSError):state="blocked";result=None;error="Runtime approval revoked; result discarded."
            if job.get("operation")=="deep-workspace" and result is not None:
                # Hold membership/project row locks through publication, preventing
                # a concurrent group edit/archive after the worker's final check.
                try:self.workspace_selection(conn,job["tenant_id"],job["qa_input"])
                except (ValueError,OSError):state="blocked";result=None;error="Workspace membership or availability changed; result discarded."
            if job.get("kind")=="candidate" and (not candidate_image() or self.approved_image(job,conn,lock=True)!=candidate_image()):
                state="blocked";result=None;error="Candidate approval or image revoked; result discarded."
            row=conn.execute("""UPDATE runs SET status=CASE WHEN cancel_requested THEN 'blocked' ELSE %s END,
                    result=CASE WHEN cancel_requested THEN NULL ELSE %s::jsonb END,
                    error=CASE WHEN cancel_requested THEN 'Cancelled during execution; result discarded.' ELSE %s END,
                    finished_at=now(),lease=NULL,lease_until=NULL
                    WHERE id=%s AND tenant_id=%s AND status='running' AND lease=%s AND lease_until>now() RETURNING id,status,cancel_requested""",
                (state,Jsonb(redact_data(result)) if result is not None else None,error,job["id"],job["tenant_id"],job["lease"])).fetchone()
            if row:
                self.event(conn,job["tenant_id"],"worker","run.cancelled" if row["cancel_requested"] else "run."+row["status"],job["id"])
            return bool(row)

def work_once(store):
    lease_seconds=1800
    job=store.claim(lease_seconds)
    if not job:return False
    with store.tracing.span({'candidate':'candidate.execute','qa':'qa.execute'}.get(job.get('kind'),'scan.execute'),job.get('traceparent')):
        return _execute_claimed(store,job,lease_seconds)

def _execute_claimed(store,job,lease_seconds):
    stop=threading.Event();lost=threading.Event()
    def heartbeat():
        while not stop.wait(lease_seconds/3):
            try:
                if not store.renew(job,lease_seconds):
                    lost.set();return
            except Exception:
                lost.set();return
    thread=threading.Thread(target=heartbeat,daemon=True)
    thread.start()
    try:
        root=store.checked_root(job["root"],job["tenant_id"])
        ref=require_sha(job["revision"])
        if git(root,"cat-file","-t",ref).decode().strip()!="commit":raise ValueError("Missing commit.")
        if job.get("kind")=="candidate":
            image=candidate_image()
            if not image or store.approved_image(job)!=image:raise ValueError("Candidate approval unavailable.")
            from .autonomous_healer import auto_heal
            scope=job.get("qa_input")
            if scope is not None:
                if not isinstance(scope,dict) or scope.get("revision")!=ref or not isinstance(scope.get("target"),str) or not re.fullmatch(r"[a-f0-9]{64}",scope["target"]):raise ValueError("Invalid persisted candidate scope.")
                # Reproduce the candidate set from immutable committed bytes before
                # calling the executor. A rehashed report alone cannot authorize
                # an altered patch, different defect or a fallback to the first.
                from .tracked import tracked
                from .autonomous_healer import candidates
                _,items,skipped=tracked(root,ref,lambda p:p.endswith(".py"))
                options=candidates(items,ref=ref,target=scope["target"])
                hashes=[hashlib.sha256(o["diff"].encode()).hexdigest() for o in options]
                if skipped or not options or any(o["file"]!=scope["file"] for o in options) or hashes!=scope["candidate_patch_sha256"]:raise ValueError("Selected committed candidate set changed; rerun QA evidence.")
                proof=auto_heal(root,True,ref=ref,target=scope["target"])
            else:proof=auto_heal(root,True,ref=ref)
            # No patch, source, raw harness or host path is published.
            result={k:proof[k] for k in ("status","revision","patch_sha256","coverage") if k in proof}
            from .closed_loop import valid_scoped_replay
            replay=proof.get("original_probe_replay")
            result["winner_verified"]=(proof.get("status")=="verified_scoped" and valid_scoped_replay(replay,ref,proof.get("patch_sha256")) and redact_data(replay)==replay)
            if scope is not None:
                result["candidate_scope"]={k:scope[k] for k in ("source_run_id","finding_id","revision","file")}
                result["winner_verified"]=bool(result["winner_verified"] and proof.get("remediation_target")==scope["target"] and proof.get("patch_sha256") in scope["candidate_patch_sha256"] and replay.get("file")==scope["file"])
            if result["winner_verified"]:
                result["original_probe_replay"]=replay
                from .remediation_receipts import candidate_metadata
                rows=candidate_metadata(proof,ref)
                result["ranked_candidate_metadata"]=[v for v in rows if v["patch_sha256"] in scope["candidate_patch_sha256"]] if scope is not None else rows
            else:result["status"]="blocked"
            if not lost.is_set():
                store.finish(job,result=result,error=None if result["winner_verified"] else "No scoped candidate verified.")
        elif job.get("kind")=="qa":
            from .enterprise_lab import run
            inputs=job["qa_input"]
            from .qa_results import seal
            if job["operation"]=="deep-workspace":
                from .deep_cli import pinned_workspace_report
                from .deep_system import digest as graph_digest
                selected=store.workspace_sources(job["tenant_id"],inputs)
                report=pinned_workspace_report(inputs["workspace_id"],selected)
                report["workspace_version"]=inputs["version"]
                report["report_sha256"]=graph_digest({k:v for k,v in report.items() if k!="report_sha256"})
                result=seal("deep-workspace",report,project_id=job["project_id"])
                # Recheck membership and archive state after analysis.
                store.workspace_sources(job["tenant_id"],inputs)
            elif job["operation"]=="reviewed-command":
                from .reviewed_commands import execute
                result=seal("reviewed-command",execute(root,job["project_id"],ref,inputs["plan_id"],job["tenant_id"]),expected_revision=ref,project_id=job["project_id"])
            elif job["operation"]=="deep-runtime":
                from .runtime_plans import execute
                result=seal("deep-runtime",execute(root,job["project_id"],ref,inputs["plan_id"],job["tenant_id"]),expected_revision=ref,project_id=job["project_id"])
            else:result=seal(job["operation"],run(root,ref,job["operation"],inputs["base"],inputs["spec"]),expected_revision=ref,project_id=job["project_id"])
            if len(json.dumps(result).encode())>4*1024*1024:raise ValueError("QA evidence exceeds export budget.")
            if not lost.is_set():
                failed=(job["operation"]=="deep-runtime" and result["result"]["runtime_status"]!="PASSED_REVIEWED_SUITE") or (job["operation"]=="reviewed-command" and result["result"]["gate_passed"] is False)
                store.finish(job,result=result,error="Reviewed operation did not pass its gate." if failed else None)
        else:
            result=inventory(root,ref)
            if not lost.is_set():store.finish(job,result=result)
    except Exception:
        if not lost.is_set():store.finish(job,error="Verification unavailable; check approved revision, toolchain and worker configuration.")
    finally:
        stop.set();thread.join(timeout=6)
    return True

class ImportRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    name: str=Field(min_length=1,max_length=120)
    checkout: str=Field(min_length=1,max_length=512)

class FindingReview(BaseModel):
    model_config=ConfigDict(extra="forbid")
    state:str=Field(min_length=1,max_length=32)
    note:str=Field(default="",max_length=1000)
    expected_version:int=Field(ge=0,lt=2147483647,strict=True)

class WorkspaceRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    name:str=Field(min_length=1,max_length=120)
    project_ids:list[str]=Field(min_length=1,max_length=50)
    version:int=Field(default=0,ge=0,lt=2147483647,strict=True)

class ProjectUpdate(BaseModel):
    model_config=ConfigDict(extra="forbid")
    name:str|None=Field(default=None,min_length=1,max_length=120)
    archived:bool|None=Field(default=None,strict=True)
    refresh:bool=Field(default=False,strict=True)

class RemoteImportRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    name:str=Field(min_length=1,max_length=120)
    url:str=Field(min_length=1,max_length=2048)
    branch:str=Field(min_length=1,max_length=128)
    access_token:str|None=Field(default=None,max_length=4096)

class ReviewedCommandRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    project_id:str=Field(pattern=r"^[a-f0-9]{32}$")
    revision:str=Field(pattern=r"^[a-f0-9]{40}$")
    plan_id:str=Field(pattern=r"^[a-f0-9]{64}$")
    confirm_reviewed:bool=Field(strict=True)

class RuntimeRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    project_id:str=Field(pattern=r"^[a-f0-9]{32}$")
    revision:str=Field(pattern=r"^[a-f0-9]{40}$")
    plan_id:str=Field(pattern=r"^[a-f0-9]{64}$")
    confirm_isolated:bool=Field(strict=True)

class WorkspaceAnalysisRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    version:int=Field(ge=1,lt=2147483647,strict=True)
    revisions:dict[str,str]=Field(min_length=1,max_length=16)

class LabRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    project_id:str=Field(min_length=1,max_length=64)
    revision:str=Field(min_length=40,max_length=40)
    operation:str=Field(min_length=1,max_length=40)
    base:str|None=Field(default=None,max_length=40)
    spec:str|None=Field(default=None,max_length=100000)

class KeyRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    role: str=Field(min_length=1,max_length=16)
    ttl_days: int=Field(default=90,ge=1,le=365,strict=True)

class ScanRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    project_id: str=Field(min_length=1,max_length=64)
    revision: str=Field(min_length=40,max_length=40)


class CandidateRequest(ScanRequest):
    source_run_id:str|None=Field(default=None,pattern=r"^[a-f0-9]{32}$")
    finding_id:str|None=Field(default=None,pattern=r"^[a-f0-9]{64}$")
    confirm_isolated:bool=Field(default=False,strict=True)


def create_app(store,webhook_secret=None,dist=None):
    @asynccontextmanager
    async def lifespan(app):
        store.validate_production()
        try:
            yield
        finally:
            store.tracing.shutdown()
    app=FastAPI(title="VeriOps Enterprise Control Plane",version="1.0.0",lifespan=lifespan)
    telemetry=RequestMetrics()
    from fastapi.exceptions import RequestValidationError
    from fastapi.responses import JSONResponse
    @app.exception_handler(RequestValidationError)
    async def invalid_request(request,exc):
        return JSONResponse(status_code=422,content={"detail":"Invalid request parameters."})
    def principal(authorization: Annotated[str|None,Header()]=None):
        value=store.authenticate(authorization)
        if not value:
            raise HTTPException(401,"Authentication required.")
        return value
    def operator(p=Depends(principal)):
        if "scan" not in CAPABILITIES.get(p["role"],[]):
            raise HTTPException(403,"Scan permission required.")
        return p
    def admin(p=Depends(principal)):
        if p["role"]!="admin":raise HTTPException(403,"Administrator role required.")
        return p
    def error(exc):
        if isinstance(exc,NotFound):
            return HTTPException(404,str(exc))
        if isinstance(exc,Conflict):
            return HTTPException(409,str(exc))
        return HTTPException(400,str(exc))

    @app.get("/v1/health")
    def health():
        with store.connect() as conn:
            conn.execute("SELECT 1")
        return {"status":"ok","mode":"enterprise-scan"}

    @app.middleware("http")
    async def no_cache(request,call_next):
        started=time.monotonic()
        request_id=uuid4().hex
        with store.tracing.span("http.request") as span:
            try:response=await call_next(request)
            except Exception:
                telemetry.observe(503,time.monotonic()-started)
                mark_http(span,503,request_id)
                raise
            telemetry.observe(response.status_code,time.monotonic()-started)
            mark_http(span,response.status_code,request_id)
            response.headers['X-Request-ID']=request_id
            response.headers["Cache-Control"]="no-store"
            response.headers["X-Content-Type-Options"]="nosniff"
            response.headers["X-Frame-Options"]="DENY"
            response.headers["Referrer-Policy"]="no-referrer"
            return response

    def monitoring(authorization: Annotated[str|None,Header()]=None):
        if not store.production:return principal(authorization)
        token=os.environ.get("VERIOPS_MONITORING_TOKEN","")
        if not (32<=len(token)<=256 and token.isascii()):
            raise HTTPException(503,"Monitoring identity is not configured.")
        if not isinstance(authorization,str) or not authorization.isascii() or not hmac.compare_digest(authorization,"Bearer "+token):
            raise HTTPException(403,"Monitoring service identity required.")

    @app.get("/v1/telemetry")
    def metrics(p=Depends(monitoring)):
        from fastapi.responses import Response
        return Response(telemetry.prometheus(),media_type="text/plain; version=0.0.4")

    @app.get("/v1/queue-telemetry")
    def queue_metrics(p=Depends(principal)):
        from fastapi.responses import Response
        from .queue_telemetry import render
        return Response(render(store.queue_metrics(p["tenant_id"])),media_type="text/plain; version=0.0.4")

    @app.get("/v1/me")
    def identity(p=Depends(principal)):
        return {"tenant_id":p["tenant_id"],"role":p["role"],"permissions":CAPABILITIES.get(p["role"],[]),"import_enabled":bool(store.repository_root),"remote_import_enabled":bool(store.repository_root and os.environ.get("VERIOPS_ENTERPRISE_REMOTE_IMPORT")=="1")}

    @app.get("/v1/workspaces")
    def workspaces(p=Depends(principal)):
        return store.workspaces(p["tenant_id"])

    @app.post("/v1/workspaces",status_code=201)
    def create_workspace(body:WorkspaceRequest,p=Depends(admin)):
        try:return store.save_workspace(p["tenant_id"],p["actor"],body.name,body.project_ids,version=body.version)
        except ValueError as exc:raise error(exc) from None

    @app.put("/v1/workspaces/{ident}")
    def update_workspace(ident:str,body:WorkspaceRequest,p=Depends(admin)):
        try:return store.save_workspace(p["tenant_id"],p["actor"],body.name,body.project_ids,ident,body.version)
        except ValueError as exc:raise error(exc) from None

    @app.delete("/v1/workspaces/{ident}")
    def delete_workspace(ident:str,version:int,p=Depends(admin)):
        try:return store.delete_workspace(p["tenant_id"],p["actor"],ident,version)
        except ValueError as exc:raise error(exc) from None

    @app.get("/v1/projects")
    def projects(p=Depends(principal)):
        return store.projects(p["tenant_id"])

    @app.post("/v1/projects/import",status_code=201)
    def import_checkout(body:ImportRequest,p=Depends(admin)):
        try:return store.import_project(p["tenant_id"],body.name,body.checkout,p["actor"])
        except ValueError as exc:raise error(exc) from None

    @app.patch("/v1/projects/{project_id}")
    def update_project(project_id:str,body:ProjectUpdate,p=Depends(admin)):
        try:return store.update_project(p["tenant_id"],project_id,p["actor"],body.name,body.archived,body.refresh)
        except ValueError as exc:raise error(exc) from None
        except (OSError,subprocess.SubprocessError,RuntimeError):raise HTTPException(409,"Approved checkout is unavailable.") from None

    @app.post("/v1/projects/import-remote",status_code=201)
    def import_remote(body:RemoteImportRequest,p=Depends(admin)):
        try:return store.import_remote(p["tenant_id"],body.name,body.url,body.branch,body.access_token,p["actor"])
        except ValueError as exc:raise error(exc) from None

    @app.post("/v1/workspaces/{ident}/deep-runs",status_code=202)
    def queue_workspace(ident:str,body:WorkspaceAnalysisRequest,idempotency_key:Annotated[str,Header(min_length=1,max_length=100)],p=Depends(operator)):
        refs=body.revisions;anchor=min(refs)
        try:return store.enqueue(p["tenant_id"],anchor,refs[anchor],"workspace:"+idempotency_key,p["actor"],kind="qa",operation="deep-workspace",qa_input={"workspace_id":ident,"version":body.version,"revisions":refs})
        except ValueError as exc:raise error(exc) from None

    @app.get("/v1/projects/{project_id}/command-plans")
    def command_plans(project_id:str,revision:str,p=Depends(principal)):
        try:
            ref=require_sha(revision)
            with store.tenant_connection(p["tenant_id"]) as conn:
                row=conn.execute("SELECT archived_at FROM projects WHERE tenant_id=%s AND id=%s",(p["tenant_id"],project_id)).fetchone()
                if not row:raise NotFound("Project not found.")
            from .reviewed_commands import listing
            return {**listing(project_id,ref,p["tenant_id"]),"can_execute":row["archived_at"] is None and "qa_lab" in CAPABILITIES[p["role"]]}
        except ValueError as exc:raise error(exc) from None
        except OSError:raise HTTPException(409,"Reviewed command catalog unavailable.") from None

    @app.post("/v1/command-runs",status_code=202)
    def queue_command(body:ReviewedCommandRequest,idempotency_key:Annotated[str,Header(min_length=1,max_length=100)],p=Depends(operator)):
        try:return store.enqueue(p["tenant_id"],body.project_id,body.revision,"command:"+idempotency_key,p["actor"],kind="qa",operation="reviewed-command",qa_input={"plan_id":body.plan_id,"confirm_reviewed":body.confirm_reviewed})
        except ValueError as exc:raise error(exc) from None

    @app.get("/v1/projects/{project_id}/runtime-plans")
    def runtime_plans(project_id:str,revision:str,p=Depends(principal)):
        try:
            ref=require_sha(revision)
            with store.tenant_connection(p["tenant_id"]) as conn:
                row=conn.execute("SELECT archived_at FROM projects WHERE tenant_id=%s AND id=%s",(p["tenant_id"],project_id)).fetchone()
                if not row:raise NotFound("Project not found.")
            from .runtime_plans import listing
            return {**listing(project_id,ref,p["tenant_id"]),"can_execute":row["archived_at"] is None and "qa_lab" in CAPABILITIES[p["role"]]}
        except ValueError as exc:raise error(exc) from None
        except OSError:raise HTTPException(409,"Runtime approval catalog unavailable.") from None

    @app.post("/v1/runtime-runs",status_code=202)
    def queue_runtime(body:RuntimeRequest,idempotency_key:Annotated[str,Header(min_length=1,max_length=100)],p=Depends(operator)):
        try:return store.enqueue(p["tenant_id"],body.project_id,body.revision,"runtime:"+idempotency_key,p["actor"],kind="qa",operation="deep-runtime",qa_input={"plan_id":body.plan_id,"confirm_isolated":body.confirm_isolated})
        except ValueError as exc:raise error(exc) from None

    @app.post("/v1/qa-runs",status_code=202)
    def queue_qa(body:LabRequest,idempotency_key:Annotated[str,Header(min_length=1,max_length=110)],p=Depends(operator)):
        try:return store.enqueue(p["tenant_id"],body.project_id,body.revision,"qa:"+idempotency_key,p["actor"],kind="qa",operation=body.operation,qa_input={"base":body.base,"spec":body.spec})
        except ValueError as exc:raise error(exc) from None

    @app.post("/v1/qa-lab")
    def qa_lab(body:LabRequest,p=Depends(operator)):
        if store.production:raise HTTPException(409,"Use the durable QA run endpoint in production.")
        try:return store.qa_lab(p["tenant_id"],body.project_id,body.revision,body.operation,body.base,body.spec,p["actor"])
        except ValueError as exc:raise error(exc) from None

    @app.get("/v1/sso/config")
    def sso_config():
        from .enterprise_sso import public_config
        return public_config(store.oidc)

    @app.get("/v1/projects/{project_id}/approval")
    def approval(project_id:str,revision:str,p=Depends(principal)):
        try:return store.approval_status(p["tenant_id"],project_id,revision)
        except ValueError as exc:raise error(exc) from None

    @app.get("/v1/admin/keys")
    def credentials(p=Depends(admin)):
        return store.list_keys(p["tenant_id"])

    @app.post("/v1/admin/keys",status_code=201)
    def create_key(body:KeyRequest,p=Depends(admin)):
        try:return store.issue_key(p["tenant_id"],body.role,p["actor"],body.ttl_days)
        except ValueError as exc:raise error(exc) from None

    @app.delete("/v1/admin/keys/{key_id}")
    def revoke_key(key_id:str,p=Depends(admin)):
        try:return store.revoke_key_id(p["tenant_id"],key_id,p["actor"])
        except ValueError as exc:raise error(exc) from None

    @app.get("/v1/runs")
    def runs(p=Depends(principal)):
        return store.runs(p["tenant_id"])

    @app.get("/v1/runs/page")
    def run_page(limit:int=50,before:str|None=None,query:str="",status:str="",p=Depends(principal)):
        try:return store.runs_page(p["tenant_id"],limit,before,query,status)
        except ValueError as exc:raise error(exc) from None

    @app.get("/v1/runs/{run_id}")
    def run(run_id:str,p=Depends(principal)):
        try:
            return store.run(p["tenant_id"],run_id)
        except ValueError as exc:
            raise error(exc) from None

    @app.get("/v1/runs/{run_id}/findings/{index}/review")
    def read_review(run_id:str,index:int,p=Depends(principal)):
        try:return store.finding_review(p["tenant_id"],run_id,index)
        except ValueError as exc:raise error(exc) from None

    @app.put("/v1/runs/{run_id}/findings/{index}/review")
    def write_review(run_id:str,index:int,body:FindingReview,p=Depends(operator)):
        if body.state in {"accepted_risk","false_positive"} and p["role"]!="admin":
            raise HTTPException(403,"Administrator review required for this disposition.")
        try:return store.finding_review(p["tenant_id"],run_id,index,p["actor"],body.state,body.note,body.expected_version)
        except ValueError as exc:raise error(exc) from None

    @app.post("/v1/runs",status_code=202)
    def enqueue(body:ScanRequest,idempotency_key:Annotated[str,Header(min_length=1,max_length=120)],p=Depends(operator)):
        try:
            return store.enqueue(p["tenant_id"],body.project_id,body.revision,'manual:'+idempotency_key,p["actor"])
        except ValueError as exc:
            raise error(exc) from None

    @app.post("/v1/candidate-runs",status_code=202)
    def enqueue_candidate(body:CandidateRequest,idempotency_key:Annotated[str,Header(min_length=1,max_length=110)],p=Depends(operator)):
        if "candidate" not in CAPABILITIES.get(p["role"],[]):raise HTTPException(403,"Candidate permission required.")
        scope=None
        if body.source_run_id is not None or body.finding_id is not None:
            if not body.source_run_id or not body.finding_id or not body.confirm_isolated:raise HTTPException(400,"Select an exact QA finding and confirm isolated verification.")
            scope={"source_run_id":body.source_run_id,"finding_id":body.finding_id,"confirm_isolated":True}
        try:return store.enqueue(p["tenant_id"],body.project_id,body.revision,"candidate:"+idempotency_key,p["actor"],kind="candidate",qa_input=scope)
        except ValueError as exc:raise error(exc) from None

    @app.post("/v1/runs/{run_id}/cancel")
    def cancel(run_id:str,p=Depends(operator)):
        try:return store.cancel(p["tenant_id"],run_id,p["actor"])
        except ValueError as exc:raise error(exc) from None

    @app.get("/v1/events")
    def events(p=Depends(principal)):
        return store.events(p["tenant_id"])

    @app.get("/v1/events/page")
    def event_page(limit:int=50,before:int|None=None,p=Depends(principal)):
        try:return store.events_page(p["tenant_id"],limit,before)
        except ValueError as exc:raise error(exc) from None

    @app.post("/v1/webhooks/github",status_code=202)
    async def webhook(request:Request):
        if not webhook_secret:
            raise HTTPException(503,"Webhook integration not configured.")
        raw=bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw)>1024*1024:
                raise HTTPException(413,"Webhook payload too large.")
        expected="sha256="+hmac.new(webhook_secret.encode(),raw,hashlib.sha256).hexdigest()
        supplied=request.headers.get("X-Hub-Signature-256","")
        if not supplied.isascii() or not hmac.compare_digest(expected,supplied):
            raise HTTPException(401,"Invalid webhook signature.")
        if request.headers.get("X-GitHub-Event")!="pull_request":
            return {"status":"ignored"}
        delivery=request.headers.get("X-GitHub-Delivery","")
        if not KEY.fullmatch(delivery) or len(delivery)>100:
            raise HTTPException(400,"Invalid delivery identifier.")
        try:
            payload=json.loads(raw)
            if payload["action"] not in {"opened","reopened","synchronize","ready_for_review"}:
                return {"status":"ignored"}
            event=payload["pull_request"]
            result=await run_in_threadpool(store.webhook,payload["installation"]["id"],payload["repository"]["full_name"],event["head"]["sha"],delivery,event["number"])
            return {"id":result["id"]}
        except ValueError as exc:
            raise error(exc) from None
        except (KeyError,TypeError):
            raise HTTPException(400,"Malformed webhook payload.") from None
    if dist and (Path(dist)/"index.html").is_file():
        dist=Path(dist)
        @app.get("/",include_in_schema=False)
        def root():
            return RedirectResponse("/enterprise")
        @app.get("/enterprise",include_in_schema=False)
        def dashboard():
            return FileResponse(dist/"index.html")
        if (dist/"assets").is_dir():
            app.mount("/assets",StaticFiles(directory=dist/"assets"),name="assets")
    app.add_middleware(IngressLimits)
    return app

def configured_store():
    return Store(os.environ.get("VERIOPS_DATABASE_URL"),os.environ.get("VERIOPS_REPOSITORY_ROOT"),os.environ.get("VERIOPS_TENANT_DATABASE_URL"),auth_dsn=os.environ.get("VERIOPS_AUTH_DATABASE_URL"))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="command",required=True)
    sub.add_parser("init")
    rls=sub.add_parser("init-rls")
    rls.add_argument("--role",required=True)
    auth_role=sub.add_parser("init-auth-role")
    auth_role.add_argument("--role",required=True)
    tenant=sub.add_parser("key-create")
    tenant.add_argument("tenant")
    tenant.add_argument("--role",choices=sorted(ROLES),required=True)
    tenant.add_argument("--ttl-days",type=int,default=90)
    reg=sub.add_parser("project-add")
    reg.add_argument("tenant")
    reg.add_argument("name")
    reg.add_argument("root")
    reg.add_argument("--github-repo")
    reg.add_argument("--installation-id",type=int)
    for action in ("candidate-approve","candidate-revoke"):
        command=sub.add_parser(action)
        command.add_argument("tenant");command.add_argument("project");command.add_argument("revision")
    api=sub.add_parser("serve")
    api.add_argument("--host",default="127.0.0.1")
    api.add_argument("--port",type=int,default=8080)
    api.add_argument("--dist",default="frontend/dist")
    worker=sub.add_parser("worker")
    worker.add_argument("--once",action="store_true")
    args=parser.parse_args()
    store=configured_store()
    if args.command=="init":
        store.initialize()
    elif args.command=="init-rls":
        store.initialize_rls(args.role)
    elif args.command=="init-auth-role":
        store.initialize_auth_role(args.role)
    elif args.command=="key-create":
        token=secrets.token_urlsafe(40)
        store.provision(args.tenant,args.role,token,ttl_days=args.ttl_days)
        print(token)
    elif args.command=="project-add":
        print(store.register(args.tenant,args.name,args.root,args.github_repo,args.installation_id))
    elif args.command in {"candidate-approve","candidate-revoke"}:
        store.candidate_approval(args.tenant,args.project,args.revision,approve=args.command=="candidate-approve")
    elif args.command=="serve":
        import uvicorn
        uvicorn.run(create_app(store,os.environ.get("VERIOPS_GITHUB_WEBHOOK_SECRET"),args.dist),host=args.host,port=args.port,access_log=False)
    elif args.once:
        store.validate_production()
        try:work_once(store)
        finally:store.tracing.shutdown()
    else:
        store.validate_production()
        try:
            while True:
                if not work_once(store):
                    time.sleep(2)
        finally:store.tracing.shutdown()

if __name__=="__main__":
    main()
