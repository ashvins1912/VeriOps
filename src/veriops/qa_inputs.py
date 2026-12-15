"""Conservative shared validation before registry access or analyzer execution."""
import re
from .multirule_replay import replay_spec

IDENT=re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
REV=re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
HASH=re.compile(r"[a-f0-9]{64}")
BASE_REQUIRED={"impact-analysis","contract-diff","scan-comparison","exact-rule-replay"}

def need(ok,message):
    if not ok:raise ValueError(message)
def matches(value,pattern):
    return type(value) is str and pattern.fullmatch(value) is not None
def text(value):
    if type(value) is not str or not value.strip() or len(value)>100000:return False
    try:return len(value.encode("utf-8"))<=400000
    except UnicodeError:return False
def validate_local(kind,body):
    need(type(body) is dict and all(type(k) is str for k in body),"Object required.")
    for key in ("project_id","workspace_id"):
        if key in body:need(matches(body[key],IDENT),"Invalid repository or workspace identity.")
    if kind in BASE_REQUIRED:need(matches(body.get("base"),REV),"Full immutable base required.")
    elif "base" in body and body["base"] is not None:need(matches(body["base"],REV),"Full immutable base required.")
    for key in ("confirm_authorized_target","confirm_trusted_code","verify_registries","malformed_json"):
        if key in body:need(type(body[key]) is bool,"Explicit boolean required.")
    if kind=="exact-rule-replay":replay_spec(body.get("spec"))
    if kind=="jira-verify":
        need(("spec" in body)!=("issue" in body),"Choose one requirements source.")
        if "spec" in body:need(text(body["spec"]),"Bounded acceptance criteria required.")
        else:need(matches(body["issue"],re.compile(r"[A-Z][A-Z0-9_]{0,30}-[0-9]{1,12}")),"Invalid issue key.")
    if kind=="incident-guard":need(text(body.get("incident")),"Bounded incident description required.")
    if kind=="auto-heal" and ("expected_revision" in body or "remediation_target" in body):
        need(matches(body.get("expected_revision"),REV) and matches(body.get("remediation_target"),HASH),"Exact finding and revision required.")
    if kind=="compliance":
        from .policy_engine import DEFAULT_PACKS,OPTIONAL_PACKS
        packs=body.get("policy_packs")
        need(type(packs) is list and 1<=len(packs)<=len(DEFAULT_PACKS)+len(OPTIONAL_PACKS) and all(type(v) is str and v in (*DEFAULT_PACKS,*OPTIONAL_PACKS) for v in packs) and len(set(packs))==len(packs),"Select installed policy packs.")

    if kind=="aibom" and "approved" in body and body["approved"] is not None:
        approved=body["approved"]
        need(type(approved) is dict and set(approved)<={"model","mcp-server"},"Invalid AI asset allowlist.")
        for values in approved.values():
            need(type(values) is list and len(values)<=500 and all(type(v) is str and re.fullmatch(r"[A-Za-z0-9@/_:.+-]{1,150}",v) for v in values) and len({v.lower() for v in values})==len(values),"Unique bounded AI asset identifiers required.")
    if kind=="performance-profile" and "iterations" in body:
        need(type(body["iterations"]) is int and 1<=body["iterations"]<=5,"Iterations must be 1–5.")
    if kind in {"pentest","load-test","chaos-test"}:
        need(type(body.get("target")) is str and 1<=len(body["target"])<=2048 and body.get("confirm_authorized_target") is True,"Authorized bounded target required.")
        if "protected" in body:need(type(body["protected"]) is bool,"Explicit protected flag required.")
        if kind=="chaos-test":
            for key,limit in (("latency_ms",2000),("error_rate_pct",100)):
                if key in body:need(type(body[key]) is int and 0<=body[key]<=limit,"Invalid fault budget.")
            if "fault_status" in body:need(type(body["fault_status"]) is int and body["fault_status"] in (429,503,504),"Invalid fault status.")
