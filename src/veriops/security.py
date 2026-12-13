"""Shared local trust-boundary checks. Redaction is best effort, not a DLP guarantee."""
from pathlib import Path
import re
import os
import threading
import time

PATTERNS=[
    re.compile(r'(?<![\w-])(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|AIza[A-Za-z0-9_-]{35}|hf_[A-Za-z0-9]{20,})(?![\w-])'),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_-]{12,}|(?:ATBB|ATCTT|ATATT)[A-Za-z0-9_-]{12,}|(?:AKIA|ASIA)[A-Z0-9]{16})\b"),
    re.compile(r"(?i)\b(?:authorization\s*[:=]\s*)?(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss)://[^/\s@]+:[^/\s@]+@"),
    re.compile(r"(?<![\w.-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}(?![\w.-])"),
    re.compile(r"(?i)\b(?:ssn|social[_ -]?security[_ -]?number)\s*[:=]\s*[\'\"]?\d{3}-\d{2}-\d{4}[\'\"]?"),
    re.compile(r"(?i)\b(?:aadhaar(?:[_ -]?number)?|aadhar(?:[_ -]?number)?)\s*[:=]\s*[\'\"]?\d{4}[ -]?\d{4}[ -]?\d{4}[\'\"]?"),
    re.compile(r"(?i)\b(?:aws_secret_access_key|api[_-]?key|access[_-]?token|client[_-]?secret|password)\s*[:=]\s*['\"][^'\"\r\n]{8,}['\"]"),
]
def redact_secrets(text):
    if not isinstance(text,str):
        raise TypeError("Expected text.")
    for key in ("VERIOPS_PROVENANCE_HMAC_KEY","VERIOPS_AI_API_KEY","JIRA_API_TOKEN","AWS_SECRET_ACCESS_KEY","AWS_SESSION_TOKEN","VERIOPS_OPERATOR_TOKEN","VERIOPS_VIEWER_TOKEN","VERIOPS_API_TOKEN","VERIOPS_DATABASE_URL","VERIOPS_TENANT_DATABASE_URL","VERIOPS_GITHUB_WEBHOOK_SECRET"):
        value=os.environ.get(key)
        if value and len(value)>=8:
            text=text.replace(value,"[REDACTED]")
    for key,value in os.environ.items():
        if key.startswith("VERIOPS_AI_") and key.endswith("_API_KEY") and value and len(value)>=8:
            text=text.replace(value,"[REDACTED]")
    for pattern in PATTERNS:
        text=pattern.sub("[REDACTED]",text)
    return text

SENSITIVE_FIELDS={re.sub(r"[^a-z0-9]","",field.lower()) for field in (
    "auth_token","api_key","password","authorization","access_token","refresh_token","client_secret",
    "private_key","jira_api_token","git_pat","ssn","social_security_number","aadhaar","aadhaar_number","aadhar","pan_card",
    "passport_no","passport_number","card_number","credit_card_number","cvv","track_data","date_of_birth",
    "dob","mrn","patient_id","medical_record_number","database_url","webhook_secret","session_token"
)}

def redact_data(value):
    if isinstance(value,str):
        return redact_secrets(value)
    if isinstance(value,list):
        return [redact_data(v) for v in value]
    if isinstance(value,dict):
        return {k:("[REDACTED]" if isinstance(k,str) and re.sub(r"[^a-z0-9]","",k.lower()) in SENSITIVE_FIELDS else redact_data(v)) for k,v in value.items()}
    return value

def assert_within_base(base_dir,target_path):
    base=Path(base_dir).resolve()
    path=Path(target_path)
    if not path.is_absolute():
        path=base/path
    if ".." in path.parts or not path.resolve().is_relative_to(base) or path.resolve()==base:
        raise ValueError("Path is outside the permitted directory.")
    return path.resolve()

def evidence_path(base,target):
    base=Path(base).resolve()
    raw=Path(target)
    if not raw.is_absolute():
        raw=base/raw
    checked=assert_within_base(base,raw)
    # Even an internal symlink can substitute evidence.
    for path in (raw,*raw.parents):
        if path==base:
            break
        if path.is_symlink():
            raise ValueError("Symlink evidence is not permitted.")
    return checked

class RateLimiter:
    """Bounded global token buckets for loopback ingress; no user-controlled bucket keys."""
    def __init__(self,read=600,write=60,clock=time.monotonic):
        self.limits={"read":read,"write":write}
        self.clock=clock
        self.state={}
        self.lock=threading.Lock()
    def allow(self,kind):
        with self.lock:
            now=self.clock()
            cap=self.limits[kind]
            tokens,last=self.state.get(kind,(cap,now))
            tokens=min(cap,tokens+(now-last)*cap/60)
            allowed=tokens>=1
            self.state[kind]=(tokens-int(allowed),now)
            return allowed
