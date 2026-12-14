"""Conservative N/N-1 declared migration and contract compatibility review."""
import re
from .assurance_models import VeriOpsAnalyzer,digest,bind_findings
from .migration_guard import migration_file
from .tracked import tracked
from .contract_compatibility import audit as api_audit
from .lineage_parsers import event_schema,source_ref
from .fullstack_lineage_auditor import MANIFEST,_manifest
from .contract_drift import compare_event
from .security import redact_data

VERSION="3"
IDENT=r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?"
# Deliberately small SQL subset. Mask comments and single-quoted literals
# without changing line offsets; refuse dialect quoting and procedure bodies.
TOKEN=re.compile(r"--[^\r\n]*|/\*[\s\S]*?\*/|'(?:''|[^'])*'")
ALTER=re.compile(r"^\s*ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?"+IDENT+r"\s+(.*)\s*$",re.I|re.S)
def _alter_actions(body):
    """Split only top-level actions, preserving offsets inside the statement."""
    depth=0;start=0;actions=[]
    for i,ch in enumerate(body):
        if ch=="(":depth+=1
        elif ch==")":
            depth-=1
            if depth<0:raise ValueError("Unbalanced ALTER expression.")
        elif ch=="," and depth==0:
            actions.append((start,body[start:i]))
            start=i+1
            if len(actions)>=64:raise ValueError("ALTER action budget exceeded.")
    if depth:raise ValueError("Unbalanced ALTER expression.")
    actions.append((start,body[start:]))
    if any(not action.strip() for _,action in actions):raise ValueError("Empty ALTER action.")
    return actions

def _alter_rule(body):
    rule=None
    # PostgreSQL permits omission of COLUMN. Exclude other ALTER
    # actions from the unqualified column-name branch.
    column=r"(?!CONSTRAINT\b|COLUMN\b|TO\b|PARTITION\b)"+IDENT
    if re.fullmatch(r"DROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?"+column+r"(?:\s+(?:CASCADE|RESTRICT))?",body,re.I):rule="ROLLOUT_DROP_COLUMN"
    elif re.fullmatch(r"RENAME\s+(?:COLUMN\s+)?"+column+r"\s+TO\s+"+IDENT,body,re.I):rule="ROLLOUT_RENAME_COLUMN"
    elif re.fullmatch(r"RENAME\s+TO\s+"+IDENT,body,re.I):rule="ROLLOUT_RENAME_TABLE"
    elif re.fullmatch(r"ALTER\s+(?:COLUMN\s+)?"+column+r"\s+SET\s+NOT\s+NULL",body,re.I):rule="ROLLOUT_SET_NOT_NULL"
    elif re.fullmatch(r"ALTER\s+(?:COLUMN\s+)?"+column+r"\s+DROP\s+DEFAULT",body,re.I):rule="ROLLOUT_DROP_DEFAULT"
    elif re.match(r"ALTER\s+(?:COLUMN\s+)?"+column+r"\s+(?:TYPE|SET\s+DATA\s+TYPE)\b",body,re.I):rule="ROLLOUT_TYPE_CHANGE"
    elif re.match(r"ADD\s+(?:COLUMN\s+)?"+IDENT+r"\s+",body,re.I) and re.search(r"\bNOT\s+NULL\b",body,re.I) and not re.search(r"\bDEFAULT\b",body,re.I):rule="ROLLOUT_REQUIRED_COLUMN"
    elif not re.fullmatch(r"ADD\s+(?:COLUMN\s+)?"+IDENT+r"\s+(?:TEXT|INTEGER|BIGINT|BOOLEAN|VARCHAR\(\d+\)|NUMERIC\(\d+,\d+\))",body,re.I):return None,True
    return rule,False

def sql_changes(path,source):
    def mask(m):
        token=m[0]
        if token.startswith("/*") and "/*" in token[2:]:raise ValueError("Nested SQL comment unsupported.")
        if token.startswith("'") and "\\" in token:raise ValueError("Ambiguous SQL string escape.")
        return "".join("\n" if c=="\n" else " " for c in token)
    masked=TOKEN.sub(mask,source)
    if re.search(r"""['"\x60]|\$\$|/\*|\*/|\$[A-Za-z_]+\$""",masked):
        raise ValueError("Unsupported SQL quoting or procedural syntax.")
    statements=masked.split(";")
    if len(statements)>1001:raise ValueError("SQL statement budget exceeded.")
    rows=[];offset=0;unknown=False
    def emit(rule,line):
        if len(rows)>=500:raise ValueError("SQL finding budget exceeded.")
        evidence={"kind":"MigrationDiff","probe_id":"rollout_compatibility_gate:"+VERSION+":"+rule,"location":source_ref("DB",path,source,line)}
        rows.append({"rule_id":rule,"severity":"HIGH","confidence":"DETERMINISTIC","policy_block":True,"description":"Direct migration syntax violates the conservative expand-only deployment policy. Use a separately reviewed phased migration.","file":path,"line":line,"status":"DETECTED","automatic_candidate":False,"evidence":[{**evidence,"artifact_sha256":digest(evidence)}]})
    for statement in statements:
        leading=len(statement)-len(statement.lstrip())
        line=masked.count("\n",0,offset+leading)+1
        start=offset;offset+=len(statement)+1
        if not statement.strip():continue
        match=ALTER.fullmatch(statement)
        if match:
            for relative,action in _alter_actions(match[1]):
                action_start=start+match.start(1)+relative+len(action)-len(action.lstrip())
                rule,unsupported=_alter_rule(action.strip())
                unknown|=unsupported
                if rule:emit(rule,masked.count("\n",0,action_start)+1)
        elif re.fullmatch(r"\s*DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?"+IDENT+r"(?:\s+(?:CASCADE|RESTRICT))?\s*",statement,re.I):
            emit("ROLLOUT_DROP_TABLE",line)
        else:unknown=True
    return rows,unknown

def compare(root,base,ref):
    _,prior,old_skip=tracked(root,base,migration_file)
    _,current,new_skip=tracked(root,ref,migration_file)
    old=dict(prior);new=dict(current);findings=[];unresolved=[]
    for path in sorted(old.keys()|new.keys()):
        if path in old and old[path]==new.get(path):continue
        if len(findings)>=500:unresolved.append("migration_budget");break
        if path in old:
            evidence={"kind":"MigrationDiff","probe_id":"rollout_compatibility_gate:3:ROLLOUT_EXISTING_MIGRATION_CHANGED","location":source_ref("DB",path,old[path],1)}
            findings.append({"rule_id":"ROLLOUT_EXISTING_MIGRATION_CHANGED","severity":"HIGH","confidence":"DETERMINISTIC","policy_block":True,"file":path,"line":1,"description":"Previously committed migration changed or disappeared; review immutable migration history.","status":"DETECTED","automatic_candidate":False,"evidence":[{**evidence,"artifact_sha256":digest(evidence)}]})
            continue
        if not path.endswith(".sql"):
            unresolved.append(path);continue
        try:
            hits,unknown=sql_changes(path,new[path])
            remaining=max(0,500-len(findings))
            findings.extend(hits[:remaining])
            if unknown or len(hits)>remaining:unresolved.append(path)
        except (ValueError,RecursionError):unresolved.append(path)
    api=api_audit(root,base,ref=ref)
    reverse_api=api_audit(root,ref,ref=base)
    for direction,report in (("old_clients_new_server",api),("new_clients_old_server",reverse_api)):
        if report.get("skipped") or not report["contracts"] or any(c.get("unresolved") for c in report["contracts"]):
            unresolved.append("openapi_coverage:"+direction)
    event_findings=[]
    _,a,as_=tracked(root,base,lambda p:p==MANIFEST)
    _,b,bs_=tracked(root,ref,lambda p:p==MANIFEST)
    if a or b:
        try:
            if as_ or bs_ or a!=b or len(a)!=1:raise ValueError("Changed declaration.")
            links=_manifest(a[0][1])
            paths={v for link in links for v in link.get("event",{}).values()}
            _,p,ps=tracked(root,base,lambda x:x in paths);_,q,qs=tracked(root,ref,lambda x:x in paths)
            p=dict(p);q=dict(q)
            if ps or qs or set(p)!=paths or set(q)!=paths:raise ValueError("Missing event source.")
            for link in links:
                if not link.get("event"):continue
                writer,reader=(link["event"][k] for k in ("producer","consumer"))
                for direction,provider,consumer in (("N_to_N_minus_1",event_schema(writer,q[writer]),event_schema(reader,p[reader])),("N_minus_1_to_N",event_schema(writer,p[writer]),event_schema(reader,q[reader]))):
                    def emit(rule,severity,message,coordinates,field,**kwargs):
                        if len(event_findings)>=500:
                            if "event_budget" not in unresolved:unresolved.append("event_budget")
                            return
                        evidence={"kind":"CrossLayerLink","probe_id":"rollout_compatibility_gate:3:"+rule,"direction":direction,"link_id":link["id"],"coordinates":coordinates,"field":field}
                        event_findings.append({"rule_id":rule,"severity":severity,"confidence":"HEURISTIC_UNVERIFIED","policy_block":False,"description":message,"file":coordinates[0]["file"],"line":coordinates[0]["line"],"automatic_candidate":False,"status":"DETECTED","evidence":[{**evidence,"artifact_sha256":digest(evidence)}]})
                    compare_event(provider,consumer,emit)
        except (ValueError,KeyError,TypeError,RecursionError):unresolved.append("event_contract_coverage")
    else:unresolved.append("event_manifest_absent")
    blocked=any(x["policy_block"] for x in findings)
    report={"revision":ref,"base":base,"analyzer":"rollout_compatibility_gate","analyzer_version":VERSION,"schema_version":1,"kind":"RolloutCompatibilityReport","findings":bind_findings(findings+event_findings,ref,"rollout_compatibility_gate",VERSION),"api_contracts":api,"api_skew":{"old_clients_new_server":api,"new_clients_old_server":reverse_api},"unresolved":unresolved,"skipped":old_skip+new_skip,"status":"BLOCKED_EXPAND_ONLY_POLICY" if blocked else "REVIEW_REQUIRED","production_approved":False,"compatibility_proven":False,"coverage":"Selected SQL syntax and immutable migration policy; existing OpenAPI checks and explicitly declared flat event schemas in both skew directions. Database dialect, locks, actual N/N-1 runtime and rollback require independent tests."}
    report=redact_data(report)
    return {**report,"artifact_sha256":digest(report)}

class RolloutAnalyzer(VeriOpsAnalyzer):
    name="rollout_compatibility_gate"
    version=VERSION
    targets=("*.sql","openapi.yaml","openapi.json",MANIFEST)
    def __init__(self,base):self.base=base
    def analyze(self,root,revision):return compare(root,self.base,revision)
