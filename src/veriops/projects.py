"""Local registry and bounded, committed-source discovery."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
from .discovery import scan, SENSITIVE
from .store import StateStore
from .security import evidence_path,redact_secrets

ID = re.compile(r"(?:[a-zA-Z0-9][a-zA-Z0-9._-]{1,62}|[a-z])")
SOURCE = {".py":"Python", ".java":"Java", ".js":"JavaScript", ".jsx":"JavaScript", ".mjs":"JavaScript", ".cjs":"JavaScript", ".ts":"TypeScript", ".tsx":"TypeScript", ".sql":"SQL"}
EXCLUDED = {"node_modules", "vendor", "dist", "build", "target", ".venv", "venv", ".git", "__pycache__", ".veriops"}

def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, timeout=30,
                          env={**os.environ, "GIT_OPTIONAL_LOCKS":"0", "GIT_NO_LAZY_FETCH":"1", "GIT_NO_REPLACE_OBJECTS":"1"}).stdout

def revision(root):
    return git(root, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()

def inventory(root, ref=None, policy_rules=None, snapshot=None, policy_cache=None, cache_scope=None):
    ref = ref or revision(root)
    # Only committed revisions may enter the shared source scope.
    if snapshot is None and re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",ref):
        from .analysis_context import analysis_scope
        with analysis_scope(root,ref):
            return _inventory(root,ref,policy_rules,snapshot,policy_cache,cache_scope)
    return _inventory(root,ref,policy_rules,snapshot,policy_cache,cache_scope)

def _inventory(root,ref,policy_rules,snapshot,policy_cache,cache_scope):
    if snapshot is not None:
        sources,skipped=snapshot
    else:
        from .blob_reader import read_sources
        sources,skipped=read_sources(root,ref,lambda name:Path(name).suffix.lower() in SOURCE,EXCLUDED)
    out = scan(root, [(p,s) for p,s in sources if Path(p).suffix.lower()==".py"])
    languages = {}
    for path, source in sources:
        suffix = Path(path).suffix.lower()
        lang = SOURCE[suffix]
        languages[lang] = languages.get(lang,0)+1
        if suffix == ".py":
            continue
        handlers = []
        from .defect_analyzer import _lexical_code
        masked=_lexical_code(source)
        if suffix != ".sql":
            code_lines=masked.splitlines()
            for n,line in enumerate(source.splitlines(),1):
                code=code_lines[n-1] if n<=len(code_lines) else ""
                def executable(match):
                    return match if match and code[match.start():match.start()+1].strip() else None
                item = {"file":path,"line":n,"handler":"unresolved (static)"}
                if suffix == ".java":
                    route = re.search(r'@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?["\']([^"\']+)["\']',line)
                    route=executable(route)
                    if route:
                        out["routes"].append({**item,"method":route[1].upper() if route[1]!="Request" else "ANY","path":route[2]})
                    topic = re.search(r'@(?:KafkaListener|RabbitListener|JmsListener)\s*\(\s*(?:(?:topics|queues|destination)\s*=\s*)?["\']([^"\']+)["\']',line)
                    model = re.search(r'@Table\s*\(\s*name\s*=\s*["\']([^"\']+)["\']',line)
                    model=executable(model)
                    if model:
                        out["database_models"].append({"file":path,"line":n,"table":model[1]})
                    declaration = re.search(r'\b(?:class|interface|record)\s+([A-Za-z_$][\w$]*)',line)
                else:
                    route = re.search(r'\b(?:app|router|server|fastify)\.(get|post|put|patch|delete|all)\s*\(\s*["\']([^"\']+)["\']',line,re.I)
                    route=executable(route)
                    if route:
                        out["routes"].append({**item,"method":route[1].upper(),"path":route[2]})
                    topic = re.search(r'\.(?:subscribe|consume)\s*\(\s*["\']([^"\']+)["\']',line)
                    declaration = re.search(r'\b(?:function|class)\s+([A-Za-z_$][\w$]*)',line)
                topic=executable(topic)
                declaration=executable(declaration)
                if topic:
                    out["consumers"].append({**item,"topic":topic[1]})
                if declaration:
                    handlers.append(declaration[1])
                log = re.search(r'\b(?:log|logger|console)\.(?:info|debug|warn|warning|error|log|trace)\s*\((.*)',line)
                log=executable(log)
                if log:
                    args = re.sub(r'''["'][^"']*["']''', "",log[1])
                    names = sorted({w for w in re.findall(r'\b[A-Za-z_$][\w$]*\b',args) if SENSITIVE.search(w)})
                    if names:
                        out["sensitive_flow_candidates"].append({**item,"ingress_names":names,"sink":"log"})
                        out["findings"].append({"rule":"LOG_SENSITIVE_CANDIDATE","file":path,"line":n,"status":"review_required","summary":"Sensitive-named identifier referenced in logging call; manually trace and verify."})
            out["services"].append({"file":path,"entry_points":sorted(set(handlers))})
        for m in re.finditer(r'\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z_][\w.]*)',source,re.I):
            if masked[m.start():m.start()+1].strip():
                out["database_models"].append({"file":path,"line":source.count("\n",0,m.start())+1,"table":m[1]})
    from .policy_engine import evaluate,load_packs
    rules=policy_rules if policy_rules is not None else load_packs()
    if policy_cache is not None:
        out["policy_violations"],out["analysis_work"]=policy_cache.evaluate(cache_scope,sources,rules)
    else:
        out["policy_violations"]=evaluate(sources,rules)
    out["policy_packs"]=sorted({r["pack"] for r in rules})
    out["policy_skipped_files"]=skipped
    out.update(revision=ref,languages=languages,scanned_files=len(sources),skipped_files=skipped,
               coverage="Committed tracked sources; Python AST, bounded same-module direct-call PHI traces, and Java/JS/TS/SQL heuristics. Review leads are not confirmed vulnerabilities.")
    if snapshot is None and re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",ref):
        from .unified_findings import build
        from .assurance_models import digest
        out["unified_scan"]=build(ref,sources,out,digest(rules))
    return out

class ProjectRegistry:
    def __init__(self,path):
        self.path = Path(path).resolve()
        self.lock = threading.RLock()
        self.cache = {}
        from .policy_cache import PolicyCache
        self.policy_cache=PolicyCache()
        self.state=StateStore(self.path.parent/"veriops.db")
        self.namespace=str(self.path)
        self.state.migrate_projects(self.path)
    def _records(self):
        return self.state.projects(self.namespace)

    def add_managed(self,project_id,root,metadata):
        from .git_connector import validate_project_id
        validate_project_id(project_id)
        root=Path(root).resolve(strict=True)
        fields={"provider","remote_url","default_branch","clone_mode","connected_via","last_synced_at","trust_execution"}
        if not fields<=set(metadata) or set(metadata)-fields-{"ref_type","checked_out_ref","head_sha","pinned_immutable_ref"}:
            raise ValueError("Invalid managed metadata.")
        revision(root)
        with self.lock, self.state.edit_projects(self.namespace) as records:
            if any(k.casefold()==project_id.casefold() for k in records):
                raise ValueError("Project already exists.")
            records[project_id]={"id":project_id,"root":str(root),"path":str(root),"recipe":None,"trusted":metadata["trust_execution"],**metadata}
        return self.public(project_id)

    def update_managed(self,project_id,metadata):
        if set(metadata)-{"clone_mode","last_synced_at","ref_type","checked_out_ref","head_sha","pinned_immutable_ref","default_branch","trusted","trust_execution","recipe","starter_recipe"}:
            raise ValueError("Invalid update.")
        with self.lock, self.state.edit_projects(self.namespace) as records:
            if project_id not in records or records[project_id].get("connected_via")!="web":
                raise ValueError("Unknown managed project.")
            records[project_id].update(metadata)
            self.cache={k:v for k,v in self.cache.items() if k[0]!=project_id}

    def remove(self,project_id):
        with self.lock, self.state.edit_projects(self.namespace) as records:
            if project_id not in records:
                raise ValueError("Unknown project.")
            del records[project_id]
            self.cache={k:v for k,v in self.cache.items() if k[0]!=project_id}

    def add(self,project_id,root,recipe=None,trusted=False):
        if not ID.fullmatch(project_id):
            raise ValueError("Use a unique lowercase project ID.")
        root = Path(root).resolve(strict=True)
        if Path(git(root,"rev-parse","--show-toplevel").decode().strip()).resolve()!=root:
            raise ValueError("Register the Git repository root.")
        revision(root)
        if recipe and not trusted:
            raise ValueError("A recipe requires explicit --trust-execution.")
        if recipe:
            recipe=Path(recipe).resolve(strict=True)
            ref=json.loads(recipe.read_text(encoding="utf-8")).get("baseline_ref","")
            if not re.fullmatch(r"[0-9a-f]{40}",ref):
                raise ValueError("Recipe requires a full baseline commit SHA.")
            git(root,"cat-file","-e",ref+"^{commit}")
        with self.lock, self.state.edit_projects(self.namespace) as records:
            if project_id in records and Path(records[project_id]['root']) != root:
                raise ValueError('Use a new project ID for a different repository to preserve audit history.')
            if any(k!=project_id and k.casefold()==project_id.casefold() for k in records):
                raise ValueError("Project ID already exists.")
            previous=records.get(project_id,{})
            if previous.get("connected_via")=="web" and trusted:
                if previous.get("clone_mode")!="full" or not previous.get("trusted") or previous.get("trusted_head_sha")!=revision(root):
                    raise ValueError("Authorize current managed revision before registering a reviewed recipe.")
                if recipe and ref!=previous["trusted_head_sha"]:
                    raise ValueError("Recipe must target the authorized revision.")
            binding=None
            if recipe and previous.get("connected_via")=="web":
                from .execution_binding import review_recipe
                _,_,binding=review_recipe(recipe,ref)
            records[project_id]={**previous,"recipe_binding":binding,"id":project_id,"root":str(root),"path":str(root),"recipe":str(recipe) if recipe else None,"trusted":bool(trusted),"trust_execution":bool(trusted),"connected_via":previous.get("connected_via","cli")}
        return self.public(project_id)
    def get(self,project_id):
        if not isinstance(project_id,str) or not ID.fullmatch(project_id):
            raise ValueError("Unknown project.")
        record=self._records().get(project_id)
        if not record:
            raise ValueError("Unknown project.")
        return self._resolve_record(record)
    def _resolve_record(self,record):
        trusted=record.get("trusted",bool(record.get("recipe")))
        if record.get("connected_via")=="web" and trusted:
            try:
                trusted=record.get("trusted_head_sha")==revision(Path(record["root"]))
            except (OSError,subprocess.SubprocessError):
                trusted=False
        return {**record,"root":Path(record["root"]),"recipe":Path(record["recipe"]) if record["recipe"] else None,"trusted":trusted}
    def public(self,project_id):
        return self._public_record(project_id,self.get(project_id))
    def _public_record(self,project_id,item):
        metadata={k:item[k] for k in ("provider","remote_url","default_branch","clone_mode","last_synced_at","ref_type","checked_out_ref","head_sha","pinned_immutable_ref","trusted_at","trusted_head_sha","starter_recipe","policy_packs","ai_profile") if k in item}
        return {"id":project_id,"name":project_id,
                "can_heal":item["recipe"] is not None and item["trusted"] and (item.get("connected_via")!="web" or bool(item.get("recipe_binding"))),"can_execute":item["trusted"],"kind":"repository","connected_via":item.get("connected_via","cli"),"trust_execution":item["trusted"],**metadata}
    def list(self):
        with self.lock:
            records=self._records()
        return [self._public_record(p,self._resolve_record(records[p])) for p in sorted(records)]
    def authorize_execution(self,project_id,confirm_trusted_code=False,operator_note="",expected_head_sha=None):
        from .git_connector import GitConnector,git_call,validate_managed_config
        if confirm_trusted_code is not True or not isinstance(operator_note,str) or not 1<=len(operator_note.strip())<=1000 or redact_secrets(operator_note)!=operator_note:
            raise ValueError("Explicit confirmation and a non-sensitive operator note are required.")
        item=self.get(project_id)
        if item.get("connected_via")!="web" or item.get("clone_mode")!="full":
            raise ValueError("Full managed history required.")
        target=GitConnector(self).managed_path(project_id)
        if target.resolve()!=item["root"].resolve():
            raise ValueError("Managed checkout mismatch.")
        validate_managed_config(target,item.get("default_branch"))
        if git_call(["rev-parse","--is-shallow-repository"],cwd=target)!="false" or git_call(["status","--porcelain","--untracked-files=all"],cwd=target):
            raise ValueError("Clean full-history checkout required.")
        head=revision(target)
        if expected_head_sha is not None and expected_head_sha!=head:
            raise ValueError("Reviewed revision has changed; inspect the current revision and confirm again.")
        receipt=self.state.authorize_execution(self.namespace,project_id,head,operator_note.strip(),str(target.resolve()))
        return {"project":self.public(project_id),"receipt":receipt}

    def scaffold_recipe(self,project_id):
        item=self.get(project_id)
        if item.get("connected_via")!="web" or not item["trusted"] or item.get("clone_mode")!="full":
            raise ValueError("Authorize current full-history checkout first.")
        root=item["root"];head=revision(root)
        files=set(git(root,"ls-tree","-r","--name-only","-z",head).decode().split("\0"))
        if "pom.xml" in files:
            adapter="maven"
        elif {"build.gradle","build.gradle.kts"}&files:
            adapter="gradle"
        elif any(f.startswith("playwright.config.") for f in files):
            adapter="playwright"
        elif "package.json" in files:
            adapter="node"
        elif any(f.endswith(".py") for f in files):
            adapter="pytest"
        else:
            raise ValueError("No supported test stack detected.")
        recipe={"baseline_ref":head,"adapter":adapter,"expected_failures":[],"patch":"candidate.patch","review_required":True}
        if adapter=="playwright":
            recipe.update(base_url=None,playwright_cmd=[])
        base=self.path.parent/"recipes";base.mkdir(mode=0o700,exist_ok=True)
        if base.is_symlink():
            raise ValueError("Unsafe recipe directory.")
        path=evidence_path(base,base/(project_id+".json"))
        try:
            with path.open("x",encoding="utf-8") as out:
                json.dump(recipe,out,indent=2)
        except FileExistsError:
            raise ValueError("Starter already exists; review it manually.") from None
        # Deliberately not registered as runnable: operator must supply RED and patch.
        with self.lock,self.state.edit_projects(self.namespace) as records:
            records[project_id]["starter_recipe"]=str(path)
        return {"project":self.public(project_id),"recipe":recipe,"path":str(path),"review_required":True}

    def save_workspace(self,body):
        from .topology import validate_workspace
        result=validate_workspace(self,body)
        self.state.save_workspace(self.namespace,result)
        return result
    def save_profile(self,project_id,body):
        from .policy_engine import gate_packs
        from .ai_providers import validate_profile
        if not isinstance(body,dict) or set(body)!={"policy_packs","ai_profile"}:
            raise ValueError("Invalid project profile.")
        packs=gate_packs(body["policy_packs"])
        profile=validate_profile(body["ai_profile"])
        with self.lock,self.state.edit_projects(self.namespace) as records:
            if project_id not in records:
                raise ValueError("Unknown project.")
            records[project_id].update(policy_packs=packs,ai_profile=profile)
            self.cache={k:v for k,v in self.cache.items() if k[0]!=project_id}
        return self.public(project_id)

    def delete_workspace(self,ident):
        self.state.delete_workspace(self.namespace,ident)
    def workspaces(self):
        return self.state.workspaces(self.namespace)
    def workspace(self,ident):
        result=next((w for w in self.workspaces() if w["id"]==ident),None)
        if result is None:
            raise ValueError("Unknown workspace.")
        return result
    def inventory(self,project_id):
        item=self.get(project_id)
        ref=revision(item["root"])
        from .policy_engine import load_packs,gate_packs
        packs=gate_packs(item.get("policy_packs"))
        rules=load_packs(packs)
        policy_digest=hashlib.sha256(json.dumps(rules,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        key=(project_id,str(item["root"]),ref,tuple(packs),policy_digest,"inventory-v2")
        with self.lock:
            cached=key in self.cache
            if cached:
                payload=self.cache.pop(key)
                self.cache[key]=payload
                result=json.loads(payload)
            else:
                result=inventory(item["root"],ref,policy_rules=rules,policy_cache=self.policy_cache,cache_scope=(project_id,str(item["root"])))
                payload=json.dumps(result,separators=(",",":"),ensure_ascii=True).encode()
                self.cache={k:v for k,v in self.cache.items() if k[0]!=project_id}
                budget=16*1024*1024
                if len(payload)<=budget:
                    while self.cache and (len(self.cache)>=8 or sum(map(len,self.cache.values()))+len(payload)>budget):
                        self.cache.pop(next(iter(self.cache)))
                    self.cache[key]=payload
            result["analysis_work"]["snapshot_cache_hit"]=cached
            if cached:
                result["analysis_work"]["policy_files_evaluated"]=0
                result["analysis_work"]["policy_files_reused"]=result["scanned_files"]
            return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry",default=".veriops/projects.json")
    commands=parser.add_subparsers(dest="command",required=True)
    add=commands.add_parser("add")
    add.add_argument("id")
    add.add_argument("root")
    add.add_argument("--recipe")
    add.add_argument("--trust-execution",action="store_true")
    commands.add_parser("list")
    args=parser.parse_args()
    registry=ProjectRegistry(args.registry)
    try:
        result=registry.add(args.id,args.root,args.recipe,args.trust_execution) if args.command=="add" else registry.list()
        print(json.dumps(result,indent=2))
    except (ValueError,OSError,subprocess.SubprocessError) as exc:
        parser.exit(1,"Registration failed: "+(str(exc) if isinstance(exc,ValueError) else type(exc).__name__)+"\n")

if __name__=="__main__":
    main()
