"""Bounded, committed configuration review. No network access or secret validation."""
import re
from pathlib import PurePosixPath
from .tracked import tracked
from .security import redact_data

RULES=(
    ("TLS_LEGACY","HIGH",re.compile(r"(?i)\b(?:ssl_protocols|ssl[-_.]?enabled[-_.]?protocols|tls[-_.]?versions?|min[-_.]?tls[-_.]?version|ssl_policy)\b.*(?:TLSv?1\.[01](?![\d])|TLS_1_[01](?![\d])|SSLv[23]\b)"),"Explicit legacy TLS/SSL setting; verify effective listener policy."),
    ("TLS_WEAK_CIPHER","HIGH",re.compile(r"(?i)\b(?:ssl_ciphers|cipher[-_.]?suites?)\b.*(?<![!A-Za-z0-9_-])(?:RC4|3DES|DES-CBC|NULL|EXPORT)(?![A-Za-z0-9_-])"),"Potential weak cipher configuration; verify effective cipher policy."),
    ("ACTUATOR_WILDCARD","MEDIUM",re.compile(r"""(?i)\bmanagement\.endpoints\.web\.exposure\.include\s*[:=]\s*['"]?\*['"]?\s*$"""),"Management endpoints broadly exposed; authentication and network exposure require verification."),
    ("TLS_VERIFY_DISABLED","HIGH",re.compile(r"(?i)^\s*(?:proxy_ssl_verify\s+off\s*;|ssl_verify_client\s+off\s*;|insecure_skip_verify\s*=\s*true)\s*$"),"Certificate verification or client certificate requirement disabled; assess intended trust boundary."),
)
def selected(path):
    p=PurePosixPath(path);name=p.name.lower()
    return name in {"nginx.conf","dockerfile","application.yml","application.yaml","application.properties","ingress.yml","ingress.yaml"} or name.startswith(("dockerfile.","application-")) or p.suffix.lower() in {".tf",".conf",".yaml",".yml"}

def analyze_sources(items):
    findings=[];truncated=False
    for path,source in items:
        if not selected(path):continue
        if len(source)>262144:truncated=True;continue
        for number,line in enumerate(source.splitlines(),1):
            if line.lstrip().startswith(("#","//",";")):continue
            for rule,severity,pattern,message in RULES:
                if pattern.search(line):
                    if len(findings)>=2000:return findings,True
                    findings.append({"rule_id":rule,"severity":severity,"file":path,"line":number,"description":message,"evidence":{"kind":"configuration_review_lead","matched_rule":rule},"confidence":"review_required"})
    return findings,truncated

def audit(root,ref=None):
    revision,items,skipped=tracked(root,ref,selected)
    findings,truncated=analyze_sources(items)
    return redact_data({"revision":revision,"findings":findings,"skipped":skipped,"truncated":truncated,"coverage":"Selected explicit single-line configuration patterns only. No assertion of effective TLS, headers, authentication, exposure or absence of vulnerabilities; no network probes."})
