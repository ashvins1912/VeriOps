"""Local-only HTTP dashboard for explicitly registered repositories."""
import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import hashlib
import os
import shutil
import mimetypes
from pathlib import Path
import re
import threading
import time
from .telemetry import RequestMetrics
import logging
import sqlite3
import subprocess
from urllib.parse import urlsplit, parse_qs
from .projects import ProjectRegistry,revision
from .access import AccessPolicy
from uuid import uuid4

from .discovery import scan
from .pipeline import heal
from .proposals import create_proposal, create_qa_plan
from .policy_engine import pack_catalog
from .guardrails import audit_diff, MAX_DIFF
from .adapters import ADAPTERS
from .git_connector import GitConnector,GitFailure,GitConflict,providers,test_remote_connection
from .store import StateStore
from .owner_identity import inspect_owner
from .security import evidence_path,redact_data,redact_secrets,RateLimiter
from .doctor import diagnose
from .metrics import scorecard
from .exporters.sarif import export_sarif
from .finding_context import finding_context
from .progress import initial,advance,finish,observe,stage,repository_status
from .universal import audit as universal_audit,checked_audit,KINDS
from .ai_providers import provider_catalog,configuration,profile_scope
from .policy_engine import policy_scope,gate_packs,load_packs


def now():
    return datetime.now(timezone.utc).isoformat()


def read_json(path, default=None):
    try:
        with path.open('rb') as stream:
            raw=stream.read(32*1024*1024+1)
        if len(raw)>32*1024*1024:
            return default
        value=json.loads(raw)
        return value if isinstance(value,dict) else default
    except (OSError, ValueError, RecursionError):
        return default


class AuditStore:
    def __init__(self, root, directory, runner=heal, registry=None):
        self.root = Path(root).resolve()
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.runner = runner
        self.registry = registry or ProjectRegistry(self.root / '.veriops/projects.json')
        self.lock = threading.RLock()
        self.connector=GitConnector(self.registry)
        self.active = None
        self.state=StateStore(self.directory.parent/"veriops.db")
        self.namespace=str(self.directory)
        self.state.migrate_runs(self.directory)
        # Atomic recovery only for a conclusively absent or replaced owner.
        self.state.recover_interrupted(self.namespace)

    def _save(self, record, operation=None):
        self.state.save_run(self.namespace,record,operation)

    def list(self, project_id=None):
        return self.state.runs(self.namespace,project_id)

    def is_busy(self):
        return self.active is not None or self.state.has_running(self.namespace)

    def repository_status(self):
        # Read transactional metadata directly: do not wait for the registry's
        # inventory or clone lock just to display active progress.
        projects=[{"id":ident,"can_execute":bool(item.get("trusted",item.get("recipe"))),"can_heal":bool(item.get("recipe") and item.get("trusted",True))} for ident,item in sorted(self.registry._records().items())]
        records,counts=self.state.progress_summary(self.namespace,[p['id'] for p in projects])
        return repository_status(projects,records,counts)

    def _progress(self,record,key):
        with self.lock:
            record['progress']=advance(record['progress'],key)
            self._save(record)

    def _finish_run(self,record,final):
        with self.lock:
            final={**final,'progress':finish(record['progress'],final['status']),'finished_at':now()}
            try:
                self._save(final)
            finally:
                self.active=None

    def detail(self, run_id):
        if not re.fullmatch(r'[0-9a-f]{32}', run_id):
            return None
        with self.lock:
            folder = self.directory / run_id
            record = self.state.run(self.namespace,run_id)
            if not record:
                return None
            try:
                evidence_path(self.directory,folder)
                for name in ('system-map.before.json','system-map.json','red.json','green.json','verified.patch','proposal/proposal.json','proposal/recipe.json'):
                    evidence_path(self.directory,folder/name)
            except ValueError:
                return {**record,'status':'blocked','patch':None,'error':'Unsafe evidence path.'}
            result = dict(record)
            for key, name in [('before', 'system-map.before.json'), ('after', 'system-map.json'), ('red', 'red.json'), ('green', 'green.json')]:
                if key not in result:
                    result[key] = read_json(folder / name)
            patch = folder / 'verified.patch'
            result['patch'] = None
            if result['status'] == 'verified':
                try:
                    with patch.open('rb') as stream:
                        data=stream.read(2*1024*1024+1)
                    digest=result.get('patch_sha256')
                    if len(data)>2*1024*1024 or not digest or hashlib.sha256(data).hexdigest()!=digest:
                        raise ValueError('Patch evidence mismatch.')
                    decoded=data.decode('utf-8')
                    if redact_secrets(decoded)!=decoded:
                        raise ValueError('Sensitive patch evidence.')
                    result['patch']=decoded
                except (OSError,ValueError):
                    result['status']='blocked'
                    result['error']='Verified patch evidence missing, invalid or sensitive; export refused.'
            if result.get('mode')=='runtime' and result['status']!='running' and result.get('runtime_evidence'):
                try:
                    from .qa_results import verify
                    verify(result['runtime_evidence'],operation='deep-runtime',revision=result['baseline_ref'],project_id=result['project_id'])
                except (ValueError,KeyError,TypeError):result.update(status='blocked',runtime_evidence=None,error='Invalid stored runtime evidence.')
            if result.get('mode')=='runtime' and result['status']=='scanned' and not result.get('runtime_evidence'):result.update(status='blocked',error='Runtime evidence missing.')
            if result.get('mode')=='reviewed-command' and result['status']!='running':
                try:
                    from .qa_results import verify
                    envelope=result['command_evidence']
                    verify(envelope,operation='reviewed-command',revision=result['baseline_ref'],project_id=result['project_id'])
                    if envelope['result']['plan_sha256']!=result['plan_id']:raise ValueError('Plan mismatch.')
                except (ValueError,KeyError,TypeError):result.update(status='blocked',command_evidence=None,error='Reviewed command evidence missing or invalid.')
            if result['status']=='scanned' and result.get('mode') not in {'runtime','reviewed-command'} and not isinstance(result.get('after'),dict):
                result['status']='blocked'
                result['error']='Scan evidence missing or invalid; rerun discovery.'
            if result.get('mode','').startswith('propose_') and result['status'] != 'running':
                result['proposal'] = read_json(folder / 'proposal/proposal.json')
                result['candidate_recipe'] = read_json(folder / 'proposal/recipe.json')
            snapshot=result.get('after') or result.get('before') or {}
            result['policy_violations'] = snapshot.get('policy_violations', []) if isinstance(snapshot,dict) else []
            proposal=result.get('proposal') or {}
            result['remediation_steps'] = proposal.get('remediation_steps', []) if isinstance(proposal,dict) else []
            return redact_data(result)

    def _launch(self,record,target,args):
        self.active=record['id']
        try:
            threading.Thread(target=target,args=args,daemon=True).start()
        except Exception:
            self._finish_run(record,{**record,'status':'blocked','error':'Audit worker could not start.'})
            raise OSError('Audit worker unavailable.') from None

    def start(self, project_id, mode='heal', operation=None):
        with self.lock:
            if self.is_busy():
                raise RuntimeError('An audit is already running.')
            project=self.registry.get(project_id)
            if mode not in ('scan','heal') or (mode == 'heal' and (not project['recipe'] or not project['trusted'])):
                raise ValueError('Project is not enabled for this operation.')
            if mode=='heal' and project.get('connected_via')=='web':
                from .execution_binding import verify_recipe
                binding=project.get('recipe_binding')
                verify_recipe(project['recipe'],binding)
                if binding['revision']!=project.get('trusted_head_sha') or revision(project['root'])!=binding['revision']:
                    raise ValueError('Reviewed revision changed.')
            run_id = uuid4().hex
            folder = self.directory / run_id
            folder.mkdir()
            record = {'id': run_id, 'recipe': project_id, 'project_id': project_id, 'mode': mode, 'status': 'running', 'created_at': now(), 'owner_pid':os.getpid(),'owner_identity':inspect_owner(os.getpid())[1]}
            if mode=='heal' and project.get('connected_via')=='web':
                record['execution_binding']=project['recipe_binding']
            record['progress']=initial(record['mode'])
            try:
                self._save(record,operation)
            except Exception:
                folder.rmdir()
                raise
            self._launch(record,self._run,(record,folder,project))
            return record

    def start_runtime(self,body):
        if type(body) is not dict or set(body)!={"project_id","revision","plan_id","confirm_isolated"} or body["confirm_isolated"] is not True:raise ValueError("Explicit runtime plan and consent required.")
        with self.lock:
            if self.is_busy():raise RuntimeError("An audit is already running.")
            project=self.registry.get(body["project_id"])
            ref=body["revision"]
            if not project["trusted"] or ref!=revision(project["root"]):raise ValueError("Review and authorize the current revision first.")
            from .runtime_plans import approved
            approved(body["project_id"],body["plan_id"],ref)
            run_id=uuid4().hex;folder=self.directory/run_id;folder.mkdir()
            record={"id":run_id,"recipe":body["project_id"],"project_id":body["project_id"],"mode":"runtime","status":"running","created_at":now(),"owner_pid":os.getpid(),"owner_identity":inspect_owner(os.getpid())[1],"baseline_ref":ref,"plan_id":body["plan_id"],"progress":initial("runtime")}
            try:self._save(record)
            except Exception:folder.rmdir();raise
            self._launch(record,self._run_runtime,(record,project))
            return record

    def _run_runtime(self,record,project):
        final={**record,"status":"blocked","error":"Reviewed isolated runtime verification unavailable."}
        try:
            self._progress(record,"prepare")
            current=self.registry.get(record["project_id"])
            if not current["trusted"] or current["root"]!=project["root"] or revision(current["root"])!=record["baseline_ref"]:raise ValueError("Reviewed project changed.")
            self._progress(record,"runtime_suite")
            from .runtime_plans import execute
            from .qa_results import seal
            result=execute(current["root"],record["project_id"],record["baseline_ref"],record["plan_id"])
            self._progress(record,"report")
            final={**record,"status":"scanned" if result["runtime_status"]=="PASSED_REVIEWED_SUITE" else "blocked","runtime_evidence":seal("deep-runtime",result,expected_revision=record["baseline_ref"],project_id=record["project_id"])}
        except Exception:pass
        finally:self._finish_run(record,final)

    def start_reviewed_command(self,body):
        if type(body) is not dict or set(body)!={"project_id","revision","plan_id","confirm_reviewed"} or body["confirm_reviewed"] is not True:raise ValueError("Reviewed command selection and consent required.")
        with self.lock:
            if self.is_busy():raise RuntimeError("An audit is already running.")
            project=self.registry.get(body["project_id"]);ref=body["revision"]
            if ref!=revision(project["root"]):raise ValueError("Refresh project revision.")
            from .reviewed_commands import approved
            _,plan=approved(body["project_id"],body["plan_id"],ref)
            run_id=uuid4().hex;folder=self.directory/run_id;folder.mkdir()
            record={"id":run_id,"recipe":body["project_id"],"project_id":body["project_id"],"mode":"reviewed-command","status":"running","created_at":now(),"owner_pid":os.getpid(),"owner_identity":inspect_owner(os.getpid())[1],"baseline_ref":ref,"plan_id":body["plan_id"],"command":plan["command"],"progress":initial("reviewed-command")}
            try:self._save(record)
            except Exception:folder.rmdir();raise
            self._launch(record,self._run_reviewed_command,(record,project))
            return record

    def _run_reviewed_command(self,record,project):
        final={**record,"status":"blocked","error":"Reviewed command unavailable or evidence invalid."}
        try:
            self._progress(record,"prepare")
            current=self.registry.get(record["project_id"])
            if current["root"]!=project["root"] or revision(current["root"])!=record["baseline_ref"]:raise ValueError("Project changed.")
            self._progress(record,"command_suite")
            from .reviewed_commands import execute
            from .qa_results import seal
            report=execute(current["root"],record["project_id"],record["baseline_ref"],record["plan_id"],state_database=self.state.path)
            self._progress(record,"report")
            final={**record,"status":"blocked" if report["gate_passed"] is False else "scanned","command_evidence":seal("reviewed-command",report,expected_revision=record["baseline_ref"],project_id=record["project_id"])}
        except Exception:pass
        finally:self._finish_run(record,final)

    def start_proposal(self, body):
        required = {'project_id','kind','files','finding','adapter','expected_failures','send_source'}
        if not isinstance(body,dict) or not required<=set(body) or set(body)-required-{'workspace_id'} or body['send_source'] is not True:
            raise ValueError('Explicit source disclosure consent is required.')
        project_id, kind = body['project_id'], body['kind']
        if not isinstance(project_id,str) or kind not in ('test','patch','qa-plan') or body['adapter'] not in ADAPTERS:
            raise ValueError('Select a real project and supported proposal type.')
        project = self.registry.get(project_id)
        if kind in ('patch','qa-plan') and not project['trusted']:
            raise ValueError('Enable local trusted execution before reproducing tests.')
        if body['adapter']=='playwright' and kind=='qa-plan' and not project['recipe']:
            raise ValueError('Register a reviewed Playwright recipe first.')
        with self.lock:
            if self.is_busy():
                raise RuntimeError('An audit is already running.')
            project=self.registry.get(project_id)
            if kind in ('patch','qa-plan') and not project['trusted']:
                raise ValueError('Enable local trusted execution before reproducing tests.')
            if body['adapter']=='playwright' and kind=='qa-plan' and not project['recipe']:
                raise ValueError('Register a reviewed Playwright recipe first.')
            workspace=None
            if body.get('workspace_id'):
                workspace=self.registry.workspace(body['workspace_id'])
                if project_id not in workspace['projects']:
                    raise ValueError('Project is not a workspace member.')
            project={**project,'effective_ai_profile':project.get('ai_profile') or (workspace or {}).get('ai_profile'),'effective_policy_packs':gate_packs([*(project.get('policy_packs') or []),*((workspace or {}).get('policy_packs') or [])])}
            if not configuration(project['effective_ai_profile'])['configured']:
                raise ValueError('Configure the AI provider locally before generating proposals.')
            selected_ref=revision(project['root'])
            if kind!='test' and project.get('connected_via')=='web' and project.get('trusted_head_sha')!=selected_ref:
                raise ValueError('Reviewed revision changed.')
            run_id = uuid4().hex
            folder = self.directory / run_id
            folder.mkdir()
            record = {'id':run_id,'project_id':project_id,'mode':'propose_'+kind,'status':'running','created_at':now(),'owner_pid':os.getpid(),'owner_identity':inspect_owner(os.getpid())[1],'adapter':body['adapter'],'baseline_ref':selected_ref}
            record['progress']=initial(record['mode'])
            try:
                self._save(record)
            except Exception:
                folder.rmdir()
                raise
            self._launch(record,self._run_proposal,(record,folder,project,body))
            return record

    def git_operation(self,operation,project_id=None,body=None):
        # Serialize against scans/heals and all managed checkout mutations.
        if not self.lock.acquire(blocking=False):
            raise GitConflict("Another repository operation is active.")
        owner=uuid4().hex
        reserved=False
        try:
            if self.is_busy():
                raise GitConflict("Wait until the active audit completes.")
            try:
                self.state.begin_operation(self.namespace,owner)
                reserved=True
            except RuntimeError:
                raise GitConflict('Another audit or repository operation is active.') from None
            if operation=="connect":
                if any(str(r.get("project_id","")).casefold()==str(body["project_id"]).casefold() for r in self.list()):
                    raise GitConflict("Choose a new project ID; existing audit history is retained.")
                result=self.connector.connect(**body)
                if body.get("auto_scan",True):
                    result={"project":result,"run":self.start(result["id"],"scan",operation=owner)}
                else:
                    result={"project":result,"run":None}
                return result
            if operation=="test":
                return test_remote_connection(**body)
            if operation=="authorize-execution":
                return self.registry.authorize_execution(project_id,**body)
            if operation=="scaffold-recipe":
                return self.registry.scaffold_recipe(project_id)
            if operation=="sync":
                return {"project":self.connector.sync_repository(project_id,**body)}
            return self.connector.remove(project_id,**body)
        finally:
            try:
                if reserved:
                    self.state.end_operation(self.namespace,owner)
            finally:
                self.lock.release()

    def _run_proposal(self, record, folder, project, body):
        with observe(lambda key:self._progress(record,key)), profile_scope(project.get('effective_ai_profile')), policy_scope(project.get('effective_policy_packs')):
            self._execute_proposal(record,folder,project,body)

    def _execute_proposal(self, record, folder, project, body):
        try:
            if body['kind']=='qa-plan':
                if project.get('connected_via')=='web' and project['recipe']:
                    from .execution_binding import verify_recipe
                    config,_=verify_recipe(project['recipe'],project.get('recipe_binding'))
                else:
                    config=read_json(project['recipe'],{}) if project['recipe'] else {}
                if body['adapter']=='playwright' and config.get('adapter')!='playwright':
                    raise ValueError('A reviewed Playwright recipe is required.')
                plan=create_qa_plan(project['root'],folder/'proposal',body['files'],body['finding'],body['adapter'],body['expected_failures'],config,expected_ref=record['baseline_ref'])
                final={**record,'status':'blocked'}
                if plan.get('gate_blocked'):
                    final['gate_blocked']=True
                if plan['status']=='VERIFIED':
                    verification=folder/'proposal/verification'
                    for name in ('verified.patch','system-map.before.json','system-map.json','red.json','green.json'):
                        shutil.copyfile(verification/name,folder/name)
                    final={**record,**plan['verification'],'status':'verified'}
                else:
                    final['error']=plan.get('reason','QA plan blocked.')
            else:
                create_proposal(project['root'],folder/'proposal',body['kind'],body['files'],body['finding'],body['adapter'],body['expected_failures'],expected_ref=record['baseline_ref'])
                final = {**record,'status':'proposed'}
            red = read_json(folder/'proposal/red.json')
            if red:
                final['red'] = red
        except Exception:
            final = {**record,'status':'blocked','error':'Proposal blocked. Check provider configuration, selected files, or RED evidence.'}
        finally:
            self._finish_run(record,final)

    def _run(self, record, folder, project):
        with observe(lambda key:self._progress(record,key)), policy_scope(project.get('policy_packs')):
            self._execute_run(record,folder,project)

    def _execute_run(self, record, folder, project):
        try:
            if record['mode'] == 'scan':
                stage('discovery')
                result = self.registry.inventory(record['project_id'])
                stage('report')
                (folder / 'system-map.json').write_text(json.dumps(redact_data(result), indent=2), encoding='utf-8')
                final = {**record, 'status': 'scanned', 'baseline_ref': result.get('revision')}
                return
            if record.get('execution_binding'):
                if revision(project['root'])!=record['execution_binding']['revision']:
                    raise ValueError('Reviewed revision changed before verification.')
                result=self.runner(project['root'],project['recipe'],folder,reviewed_binding=record['execution_binding'])
            else:
                result = self.runner(project['root'], project['recipe'], folder)
            final = {**record, 'status': 'verified' if result.get('status') == 'verified' else 'blocked'}
            for key in ('red', 'green', 'changed_files', 'diff_stat', 'baseline_ref', 'adapter', 'patch_sha256','new_policy_violations'):
                if key in result:
                    final[key] = result[key]
        except Exception:
            summary=read_json(folder/'summary.json',{}) or {}
            final = {**record, 'status': 'blocked', 'error': 'Audit failed a verification gate or could not complete.'}
            for key in ('red','green','new_policy_violations','baseline_ref'):
                if key in summary:
                    final[key]=summary[key]
            if str(summary.get('error','')).startswith(('RED gate:','GREEN gate:','GREEN policy gate:')):
                final['gate_blocked']=True
        finally:
            self._finish_run(record,final)


def make_server(store, port=8000, dist=None, access=None, limiter=None):
    access = access if access is not None else AccessPolicy.from_env()
    dist = Path(dist).resolve() if dist else None
    limiter=limiter if limiter is not None else RateLimiter()
    telemetry=RequestMetrics()
    from .tracing import configured_trace,mark_http
    tracing=configured_trace('veriops-local')

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(15)

        def log_message(self, *args):
            pass  # Do not emit request paths or payloads into logs.

        def send_data(self, status, body, kind='application/json; charset=utf-8'):
            if isinstance(body, dict) or isinstance(body, list):
                body = json.dumps(redact_data(body)).encode()
            self._response_started=True
            self._status_code=status
            self.send_response(status)
            self.send_header('Content-Type', kind)
            self.send_header('X-Request-ID',getattr(self,'_request_id',uuid4().hex))
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            self.end_headers()
            self.wfile.write(body)

        def error(self, status, message):
            self.send_data(status, {'error': message,'request_id':getattr(self,'_request_id',None),'retryable':status in (408,429,503,504)})

        def allowed(self):
            hosts = {f'127.0.0.1:{self.server.server_port}', f'localhost:{self.server.server_port}'}
            if self.headers.get('Host') not in hosts:
                self.error(403, 'Local requests only.')
                return False
            origin = self.headers.get('Origin')
            origins = {'http://' + h for h in hosts} | {'http://localhost:5173', 'http://127.0.0.1:5173'}
            if origin and origin not in origins:
                self.error(403, 'Origin not allowed.')
                return False
            if self.path.startswith('/api/') and not limiter.allow('read' if self.command=='GET' else 'write'):
                self.error(429,'Request rate exceeded. Retry shortly.')
                return False
            return True

        def authorized(self, action):
            role = access.role(self.headers.get('Authorization'))
            if role is None:
                self.error(401, 'Enter an authorized local access token.')
                return None
            if not access.permits(role, action):
                self.error(403, 'This role cannot execute audits.')
                return None
            return role

        def dispatch(self,handler):
            self._response_started=False
            self._request_id=uuid4().hex
            self._status_code=None
            started=time.monotonic()
            with tracing.span("http.request") as span:
                try:
                    handler()
                except (BrokenPipeError,ConnectionResetError):
                    self.close_connection=True
                except Exception as exc:
                    # Never log payloads, repository paths, credentials or exception text.
                    logging.getLogger(__name__).warning('Local API operation failed (%s)',type(exc).__name__)
                    self.close_connection=True
                    if not self._response_started:
                        try:
                            self.error(503,'Operation unavailable. Check local repository and state, then retry.')
                        except OSError:
                            pass
                finally:
                    telemetry.observe(self._status_code,time.monotonic()-started)
                    mark_http(span,self._status_code,self._request_id)

        def do_GET(self):
            self.dispatch(self.get_request)

        def get_request(self):
            if not self.allowed():
                return
            parsed = urlsplit(self.path)
            path = parsed.path
            project_id = parse_qs(parsed.query).get('project', [''])[0]
            role = self.authorized('read') if path.startswith('/api/') else None
            if path.startswith('/api/') and role is None:
                return
            if path == '/api/health':
                try:
                    ai_ready=configuration()['configured']
                except (ValueError,TypeError):
                    ai_ready=False
                self.send_data(200, {'status': 'ok', 'mode': 'local-projects', 'role': role, 'can_run': access.permits(role, 'run'), 'ai_configured': ai_ready, 'github_cli_available': bool(shutil.which('gh'))})
            elif path in {'/api/ai/providers','/api/ai/health'}:
                try:
                    if path.endswith('providers'):
                        self.send_data(200,provider_catalog())
                    else:
                        params=parse_qs(parsed.query)
                        profile=None
                        if 'project' in params:
                            item=store.registry.get(params['project'][0])
                            profile=item.get('ai_profile')
                            if not profile and 'workspace' in params:
                                workspace=store.registry.workspace(params['workspace'][0])
                                if params['project'][0] not in workspace['projects']:
                                    raise ValueError('Unknown membership.')
                                profile=workspace.get('ai_profile')
                        self.send_data(200,configuration(profile))
                except ValueError:
                    self.error(503,'Invalid AI configuration.')
            elif path == '/api/workspaces':
                self.send_data(200,store.registry.workspaces())
            elif path.startswith('/api/workspaces/'):
                try:
                    self.send_data(200,store.registry.workspace(path.removeprefix('/api/workspaces/')))
                except ValueError:
                    self.error(404,'Unknown workspace.')
            elif re.fullmatch(r'/api/projects/[A-Za-z0-9][A-Za-z0-9._-]{0,62}/export',path):
                try:
                    from .exporters.report_exporter import build_report,render
                    fmt=parse_qs(parsed.query).get('format',['json'])[0]
                    project=store.registry.get(path.split('/')[3])
                    public=store.registry.public(path.split('/')[3])
                    public['current_revision']=revision(project['root'])
                    measured=scorecard([public],store.list(public['id']),store.detail)
                    metrics={k:measured[k] for k in ('workspace_score','verified_fixes','gate_blocked_candidates','mttvf_seconds','regression_prevention_rate','duration_samples')}
                    data,content_type=render(build_report(project['root'],project.get('policy_packs'),metrics),fmt)
                    self.send_data(200,data,content_type)
                except Exception:
                    self.error(400,'Report unavailable; check format and current revision.')
            elif re.fullmatch(r'/api/projects/[A-Za-z0-9][A-Za-z0-9._-]{0,62}/aibom',path):
                try:
                    self.send_data(200,universal_audit(store.registry,'aibom',{'project_id':path.split('/')[3]}))
                except Exception:
                    self.error(400,'AIBOM unavailable.')
            elif path == '/api/git/providers':
                try:
                    self.send_data(200,providers())
                except ValueError:
                    self.error(503,'Invalid Git host configuration.')
            elif path == '/api/local-scan-queue':
                try:
                    from .local_scan_queue import LocalScanQueue
                    queue=LocalScanQueue(store.registry)
                    job=parse_qs(parsed.query).get("job",[""])[0]
                    self.send_data(200,queue.status(job) if job else queue.list(project_id or None))
                except (ValueError,OSError):self.error(400,"Local scan queue unavailable.")
            elif path == '/api/command-plans':
                try:
                    project=store.registry.get(project_id)
                    from .reviewed_commands import listing
                    self.send_data(200,{**listing(project_id,revision(project["root"])),"can_execute":access.permits(role,"run")})
                except (ValueError,OSError,subprocess.SubprocessError):self.error(400,"Reviewed command catalog unavailable.")
            elif path == '/api/runtime-plans':
                query=parse_qs(urlsplit(self.path).query)
                try:
                    ident=query.get("project",[""])[0];project=store.registry.get(ident)
                    from .runtime_plans import listing
                    self.send_data(200,{**listing(ident,revision(project["root"])),"can_execute":project["trusted"]})
                except (ValueError,OSError,subprocess.SubprocessError):self.error(400,"Runtime approval catalog unavailable.")
            elif path == '/api/doctor':
                probe=parse_qs(parsed.query).get('probe_provider',['0'])[0]=='1'
                if probe and self.authorized('run') is None:
                    return
                self.send_data(200,diagnose(store.root,probe))
            elif path == '/api/finding-context':
                if self.authorized('run') is None:
                    return
                params=parse_qs(parsed.query)
                try:
                    self.send_data(200,finding_context(store.registry,project_id,params['revision'][0],params['file'][0],int(params['line'][0]),params['rule'][0]))
                except (KeyError,ValueError,OSError):
                    self.error(400,'Current committed finding context unavailable.')
                except Exception:
                    self.error(503,'Finding preview unavailable.')
            elif path == '/api/accuracy-benchmark':
                from .accuracy_benchmark import benchmark
                result=benchmark()
                if parse_qs(parsed.query).get('validated')==['1']:
                    from .qa_results import seal
                    result=seal('benchmark',result)
                self.send_data(200,result)
            elif path == '/api/telemetry':
                self.send_data(200,telemetry.prometheus(),'text/plain; version=0.0.4; charset=utf-8')
            elif path == '/api/metrics':
                try:
                    projects=store.registry.list()
                    for project in projects:
                        try:
                            project['current_revision']=revision(store.registry.get(project['id'])['root'])
                        except Exception:
                            project['current_revision']='unavailable'
                    result=scorecard(projects,store.list(),store.detail)
                    result['audit_integrity']=store.state.audit_integrity()
                    self.send_data(200,result)
                except Exception:
                    self.error(503,'Metrics or metadata integrity unavailable.')
            elif path == '/api/export/sarif':
                try:
                    self.send_data(200,export_sarif(store.registry.inventory(project_id)))
                except (ValueError,OSError):
                    self.error(400,'Repository export unavailable.')
            elif path == '/api/policies':
                self.send_data(200, pack_catalog())
            elif path == '/api/repository-status':
                self.send_data(200,store.repository_status())
            elif path == '/api/projects':
                self.send_data(200, store.registry.list())
            elif path == '/api/system-map':
                try:
                    self.send_data(200, store.registry.inventory(project_id))
                except ValueError:
                    self.error(400, 'Unknown project.')
                except Exception:
                    self.error(503, 'Repository scan unavailable. Check the registered Git checkout.')
            elif path == '/api/runs':
                try:
                    store.registry.get(project_id)
                    params=parse_qs(parsed.query)
                    if 'limit' in params or 'before' in params:
                        limit=int(params.get('limit',['100'])[0])
                        before=params.get('before',[None])[0]
                        self.send_data(200,store.state.runs_page(store.namespace,project_id,limit,before))
                    else:
                        self.send_data(200, store.list(project_id))
                except ValueError:
                    self.error(400, 'Unknown project.')
            elif path.startswith('/api/runs/'):
                detail = store.detail(path.removeprefix('/api/runs/'))
                if detail is None:
                    self.error(404, 'Run not found.')
                else:
                    self.send_data(200, detail)
            elif dist and not path.startswith('/api/'):
                target = (dist / ('index.html' if path == '/' else path.lstrip('/'))).resolve()
                if target.is_relative_to(dist) and target.is_file():
                    self.send_data(200, target.read_bytes(), mimetypes.guess_type(target)[0] or 'application/octet-stream')
                else:
                    self.error(404, 'Not found.')
            else:
                self.error(404, 'Not found. Start Vite or build the frontend.')

        def git_request(self,operation,project_id=None):
            if self.headers.get_content_type()!='application/json':
                return self.error(415,'JSON required.')
            try:
                size=int(self.headers.get('Content-Length','0'))
                if len(self.headers.get_all('Content-Length',[]))!=1 or not 0<size<=16384 or self.headers.get('Transfer-Encoding'):
                    raise ValueError()
                self.connection.settimeout(15)
                body=json.loads(self.rfile.read(size))
                if not isinstance(body,dict):
                    raise ValueError()
                permitted={"connect":{"project_id","repo_url","provider","branch","clone_mode","auth_token","username","trust_execution","auto_scan","ref","ref_type"},"sync":{"auth_token","username","upgrade_to_full_history","new_ref","ref_type"},"delete":{"delete_checkout"},"test":{"repo_url","provider","auth_token","username"},"authorize-execution":{"confirm_trusted_code","operator_note","expected_head_sha"},"scaffold-recipe":set()}[operation]
                if set(body)-permitted or (operation=="connect" and not {"project_id","repo_url"}<=set(body)):
                    raise ValueError()
                result=store.git_operation(operation,project_id,body)
                self.send_data(201 if operation=="connect" else 200,result)
            except GitConflict as exc:
                self.error(409,str(exc))
            except GitFailure as exc:
                self.error(502,str(exc))
            except (ValueError,TypeError,UnicodeError):
                self.error(400,'Invalid repository URL, host, branch, project ID, credentials or operation options.')
            except Exception:
                self.error(503,'Repository operation unavailable.')
            finally:
                if isinstance(locals().get('body'),dict):
                    body.pop('auth_token',None)
                self.close_connection=True

        def do_DELETE(self):
            self.dispatch(self.delete_request)

        def delete_request(self):
            if not self.allowed() or self.authorized('run') is None:
                return
            match=re.fullmatch(r'/api/projects/([A-Za-z0-9][A-Za-z0-9._-]{0,62})',self.path)
            if not match:
                return self.error(404,'Not found.')
            self.git_request('delete',match[1])

        def universal_request(self,kind,project_id=None):
            if self.headers.get_content_type()!='application/json':
                return self.error(415,'JSON required.')
            owner=uuid4().hex
            try:
                size=int(self.headers.get('Content-Length','0'))
                if len(self.headers.get_all('Content-Length',[]))!=1 or self.headers.get('Transfer-Encoding') or not 0<size<=128*1024:
                    raise ValueError()
                raw=self.rfile.read(size)
                if len(raw)!=size:
                    raise ValueError("Incomplete body.")
                body=json.loads(raw)
                if not isinstance(body,dict):
                    raise ValueError("Object required.")
                if project_id is not None:
                    if 'project_id' in body:
                        raise ValueError('Invalid project request.')
                    body['project_id']=project_id
            except (ValueError,TypeError,UnicodeError):
                return self.error(400,'Invalid audit request or input limits exceeded.')
            except (TimeoutError,ConnectionError):
                return self.error(408,'Request body unavailable.')
            try:
                store.state.begin_operation(store.namespace,owner)
            except RuntimeError:
                return self.error(409,'An audit or repository operation is already active.')
            except sqlite3.Error:
                return self.error(503,'Audit state temporarily unavailable.')
            try:
                try:
                    validated=body.pop('include_validation',False)
                    if type(validated) is not bool:raise ValueError('Invalid validation option.')
                    from .qa_results import CATALOG
                    if kind in CATALOG:
                        envelope=checked_audit(store.registry,kind,body)
                        result=envelope if validated else envelope['result']
                    else:
                        if validated:raise ValueError('Not an analysis operation.')
                        result=store.registry.save_workspace(body) if kind=='workspace' else universal_audit(store.registry,kind,body)
                finally:
                    store.state.end_operation(store.namespace,owner)
            except (ValueError,TypeError):
                return self.error(400,'Audit unavailable. Check selection, authorized target, configured tools and input limits.')
            except (TimeoutError,subprocess.TimeoutExpired):
                return self.error(504,'Audit timed out; inspect tool and target availability before retrying.')
            except Exception:
                return self.error(503,'Audit execution or state unavailable. Check environment diagnostics before retrying.')
            self.send_data(201 if kind=='workspace' else 200,result)

        def do_POST(self):
            self.dispatch(self.post_request)

        def post_request(self):
            if not self.allowed():
                return
            if self.authorized('run') is None:
                return
            match=re.fullmatch(r'/api/projects/([A-Za-z0-9][A-Za-z0-9._-]{0,62})/(auto-heal|runtime-shield)',self.path)
            if match:
                return self.universal_request(match[2],match[1])
            if self.path=='/api/workspaces':
                return self.universal_request('workspace')
            if self.path.startswith('/api/audit/') and self.path.removeprefix('/api/audit/') in KINDS:
                return self.universal_request(self.path.removeprefix('/api/audit/'))
            if self.path=='/api/projects/connect':
                return self.git_request('connect')
            if self.path=='/api/git/test-connection':
                return self.git_request('test')
            match=re.fullmatch(r'/api/projects/([A-Za-z0-9][A-Za-z0-9._-]{0,62})/(sync|authorize-execution|scaffold-recipe)',self.path)
            if match:
                return self.git_request(match[2],match[1])
            if self.path not in ('/api/runs','/api/proposals','/api/guardrail/audit-diff','/api/runtime-runs','/api/command-runs','/api/local-scan-queue'):
                return self.error(404, 'Not found.')
            if self.headers.get_content_type() != 'application/json':
                return self.error(415, 'JSON required.')
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if len(self.headers.get_all('Content-Length',[]))!=1 or self.headers.get('Transfer-Encoding') or not 0 < size <= (MAX_DIFF*6+4096 if self.path == '/api/guardrail/audit-diff' else 16384 if self.path == '/api/proposals' else 1024):
                    raise ValueError()
                body = json.loads(self.rfile.read(size))
                if self.path == '/api/guardrail/audit-diff':
                    if not isinstance(body,dict) or set(body) not in ({'project_id','diff'},{'project_id','diff','expected_revision'}) or not isinstance(body['project_id'],str) or not isinstance(body['diff'],str) or len(body['diff'].encode())>MAX_DIFF or ('expected_revision' in body and (type(body['expected_revision']) is not str or not re.fullmatch(r'[a-f0-9]{40}|[a-f0-9]{64}',body['expected_revision']))):
                        raise ValueError()
                    project=store.registry.get(body['project_id'])
                    with store.lock:
                        if store.is_busy():
                            return self.error(409,'An audit is already running.')
                        project=store.registry.get(body['project_id'])
                        owner=uuid4().hex
                        try:
                            store.state.begin_operation(store.namespace,owner)
                        except RuntimeError:
                            return self.error(409,'An audit or repository operation is already active.')
                        try:
                            result=audit_diff(project['root'],body['diff'],rules=load_packs(gate_packs(project.get('policy_packs'))),expected_revision=body.get('expected_revision'))
                        finally:
                            store.state.end_operation(store.namespace,owner)
                    self.send_data(200,result)
                    return
                if self.path == '/api/local-scan-queue':
                    try:
                        from .local_scan_queue import LocalScanQueue
                        queue=LocalScanQueue(store.registry)
                        if type(body) is not dict:raise ValueError("Queue object required.")
                        action=body.get("action")
                        if action=="enqueue" and set(body)=={"action","project_id","revision","request_key"}:
                            self.send_data(202,queue.enqueue(body["project_id"],body["revision"],body["request_key"]))
                        elif action=="cancel" and set(body)=={"action","job"}:self.send_data(200,queue.cancel(body["job"]))
                        elif action=="work-once" and set(body)=={"action","confirm"} and body["confirm"] is True:
                            # The durable queue itself owns claim/lease/heartbeat.
                            self.send_data(200,queue.work_once())
                        else:raise ValueError("Unsupported queue action.")
                    except (ValueError,TypeError,OSError):self.error(400,"Invalid local scan queue action.")
                    except RuntimeError:self.error(409,"Local scan queue busy.")
                    return
                if self.path == '/api/command-runs':
                    try:self.send_data(202,store.start_reviewed_command(body))
                    except (ValueError,TypeError,OSError):self.error(400,'Select an approved command and confirm the reviewed inputs.')
                    except RuntimeError:self.error(409,'An audit is already running.')
                    return
                if self.path == '/api/runtime-runs':
                    try:self.send_data(202,store.start_runtime(body))
                    except (ValueError,TypeError,OSError):self.error(400,'Select a reviewed plan, authorize the current revision and confirm isolated execution.')
                    except RuntimeError:self.error(409,'An audit is already running.')
                    return
                if self.path == '/api/proposals':
                    try:
                        self.send_data(202,store.start_proposal(body))
                    except (ValueError, TypeError):
                        self.error(400, 'Proposal requires a registered project, configured provider, consent and trusted execution for patch generation.')
                    except RuntimeError:
                        self.error(409, 'An audit is already running.')
                    return
                if isinstance(body, dict) and set(body) == {'project_id', 'mode'} and isinstance(body['project_id'], str) and isinstance(body['mode'], str):
                    project_id, mode = body['project_id'], body['mode']
                else:
                    raise ValueError()
            except (ValueError, UnicodeError):
                return self.error(400, 'Choose a registered project and scan or heal mode.')
            try:
                self.send_data(202, store.start(project_id, mode))
            except ValueError:
                self.error(400, 'Unknown project or operation not enabled.')
            except RuntimeError:
                self.error(409, 'An audit is already running.')

    class BoundedServer(ThreadingHTTPServer):
        def __init__(self,*args):
            self.slots=threading.BoundedSemaphore(32)
            super().__init__(*args)
        def server_close(self):
            try:super().server_close()
            finally:tracing.shutdown()
        def process_request(self,request,address):
            if not self.slots.acquire(blocking=False):
                try:
                    request.settimeout(1)
                    request.sendall(b'HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                except OSError:
                    pass
                finally:
                    self.shutdown_request(request)
                return
            try:
                super().process_request(request,address)
            except BaseException:
                self.slots.release()
                raise
        def process_request_thread(self,request,address):
            try:
                super().process_request_thread(request,address)
            finally:
                self.slots.release()
    return BoundedServer(('127.0.0.1', port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', default='.')
    parser.add_argument('--port', type=int, default=8000)
    args = parser.parse_args()
    root = Path(args.root).resolve()
    store = AuditStore(root, root / '.veriops/runs')
    with make_server(store, args.port, root / 'frontend/dist') as server:
        print(f'VeriOps API: http://127.0.0.1:{server.server_port}', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
