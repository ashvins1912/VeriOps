"""Bounded, committed configuration review. No network access or secret validation."""
import re
from pathlib import PurePosixPath
from .tracked import tracked
from .security import redact_data

RULES=(
    ("TLS_LEGACY","HIGH",re.compile(r"(?i)\b(?:ssl_protocols|ssl[-_.]?enabled[-_.]?protocols|tls[-_.]?versions?|min[-_.]?tls[-_.]?version|ssl_policy)\b.*(?:TLSv?1\.[01](?![\d])|TLS_1_[01](?![\d])|SSLv[23]\b)"),"Explicit legacy TLS/SSL setting; verify effective listener policy."),
    ("TLS_WEAK_CIPHER","HIGH",re.compile(r"(?i)\b(?:ssl_ciphers|cipher[-_.]?suites?)\b.*(?<![!A-Za-z0-9_-])(?:RC4|3DES|DES-CBC|NULL|EXPORT)(?![A-Za-z0-9_-])"),"Potential weak cipher configuration; verify effective cipher policy."),
    ("ACTUATOR_WILDCARD","MEDIUM",re.compile(r"""(?i)\bmanagement\.endpoints\.web\.exposure\.include\s*[:=]\s*['"]?\*['"]?\s*$"""),"Management endpoints broadly exposed; authentication and network exposure require verification."),
    ("TLS_VERIFY_DISABLED","HIGH",re.compile(r"(?i)^\s*(?:proxy_ssl_verify\s+off\s*;|insecure_skip_verify\s*=\s*true)\s*$"),"Upstream certificate verification disabled; assess intended trust boundary."),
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


def inspect_local_tls(policy_path,policy_sha256):
    """One verified TLS handshake against a separately approved loopback fixture.

    No DNS resolution, redirects, application requests, credentials or insecure
    TLS fallback. This operator-only utility is not a tenant-facing API.
    """
    import hashlib
    import os
    import socket
    import ssl
    import time
    from .production_acceptance import _read,_decode
    raw=_read(policy_path,8192)
    if not isinstance(policy_sha256,str) or hashlib.sha256(raw).hexdigest()!=policy_sha256:
        raise ValueError("Trusted target policy digest mismatch.")
    policy=_decode(raw)
    if not isinstance(policy,dict) or set(policy)!={"scope","address","port","hostname"} or policy["scope"]!="approved_loopback_fixture":
        raise ValueError("Explicit loopback fixture policy required.")
    address=policy["address"];port=policy["port"];hostname=policy["hostname"]
    if address not in ("127.0.0.1","::1") or type(port) is not int or not 1<=port<=65535:
        raise ValueError("Only exact numeric loopback targets are permitted.")
    if not isinstance(hostname,str) or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?",hostname):
        raise ValueError("Explicit TLS verification hostname required.")
    target=f"[{address}]:{port}" if address=="::1" else f"{address}:{port}"
    allowed=os.environ.get("VERIOPS_ALLOWED_TARGETS","")
    if len(allowed)>4096 or target not in {part.strip() for part in allowed.split(",")}:
        raise ValueError("Target is not explicitly allowlisted.")
    context=ssl.create_default_context()
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    result={"policy_sha256":policy_sha256,"status":"unverified","coverage":"Single standard verified TLS handshake; no claim about other protocols, cipher support or application security."}
    try:
        family=socket.AF_INET6 if address=="::1" else socket.AF_INET
        with socket.socket(family,socket.SOCK_STREAM) as stream:
            stream.settimeout(5)
            stream.connect((address,port))
            with context.wrap_socket(stream,server_hostname=hostname) as tls:
                cert=tls.getpeercert()
                expires=ssl.cert_time_to_seconds(cert["notAfter"])
                days=int((expires-time.time())//86400)
                result.update(status="verified",protocol=tls.version(),cipher=tls.cipher()[0],certificate_sha256=hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest(),days_to_expiry=days,expires_within_30_days=days<30)
    except ssl.SSLCertVerificationError as exc:
        result.update(status="certificate_verification_failed",verify_code=exc.verify_code)
    except (OSError,ValueError,KeyError):
        result["status"]="handshake_unavailable"
    return result

def main():
    import argparse
    import json
    parser=argparse.ArgumentParser(description="Inspect one independently approved loopback TLS fixture.")
    parser.add_argument("--policy",required=True)
    parser.add_argument("--policy-sha256",required=True)
    args=parser.parse_args()
    try:result=inspect_local_tls(args.policy,args.policy_sha256)
    except (ValueError,OSError):
        print(json.dumps({"status":"invalid_policy"}));return 1
    print(json.dumps(result,sort_keys=True,indent=2))
    return 0 if result["status"]=="verified" else 1

if __name__=="__main__":raise SystemExit(main())
