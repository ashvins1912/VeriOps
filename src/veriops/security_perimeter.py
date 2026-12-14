"""Bounded, committed configuration review. No network access or secret validation."""
import re
import hashlib
import threading
import time
from pathlib import PurePosixPath
from .tracked import tracked
from .security import redact_data
from .assurance_models import VeriOpsAnalyzer,normalize_report,digest

RULES=(
    ("TLS_LEGACY","HIGH",re.compile(r"(?i)\b(?:ssl_protocols|ssl[-_.]?enabled[-_.]?protocols|tls[-_.]?versions?|min[-_.]?tls[-_.]?version|ssl_policy)\b.*(?:TLSv?1\.[01](?![\d])|TLS_1_[01](?![\d])|SSLv[23]\b)"),"Explicit legacy TLS/SSL setting; verify effective listener policy."),
    ("TLS_WEAK_CIPHER","HIGH",re.compile(r"(?i)\b(?:ssl_ciphers|cipher[-_.]?suites?)\b.*(?<![!A-Za-z0-9_-])(?:RC4|3DES|DES-CBC|NULL|EXPORT)(?![A-Za-z0-9_-])"),"Potential weak cipher configuration; verify effective cipher policy."),
    ("ACTUATOR_WILDCARD","MEDIUM",re.compile(r"""(?i)\bmanagement\.endpoints\.web\.exposure\.include\s*[:=]\s*['"]?\*['"]?\s*$"""),"Management endpoints broadly exposed; authentication and network exposure require verification."),
    ("TLS_VERIFY_DISABLED","HIGH",re.compile(r"(?i)^\s*(?:proxy_ssl_verify\s+off\s*;|insecure_skip_verify\s*=\s*true)\s*$"),"Upstream certificate verification disabled; assess intended trust boundary."),
    ("CSP_UNSAFE_DIRECTIVE","MEDIUM",re.compile(r"(?i)\b(?:content-security-policy|content_security_policy)\b.*(?:unsafe-inline|unsafe-eval)"),"Explicit permissive CSP directive; review the effective policy and nonce/hash restrictions."),
    ("COOKIE_SECURE_DISABLED","HIGH",re.compile(r"(?i)\b(?:server\.servlet\.session\.cookie\.secure|cookie_secure|session_cookie_secure)\s*[:=]\s*false\b"),"Explicit session cookie Secure flag disabled."),
    ("COOKIE_HTTPONLY_DISABLED","MEDIUM",re.compile(r"(?i)\b(?:server\.servlet\.session\.cookie\.http-only|cookie_httponly|session_cookie_httponly)\s*[:=]\s*false\b"),"Explicit session cookie HttpOnly flag disabled."),
    ("NGINX_COOKIE_FLAG_DISABLED","HIGH",re.compile(r"(?i)^\s*proxy_cookie_flags\s+[^;]+\b(?:nosecure|nohttponly)\b[^;]*;\s*$"),"Explicit disabled upstream cookie security flag; review intended cookie scope."),
    ("DEBUG_ROUTE_DECLARED","MEDIUM",re.compile(r"(?i)^\s*location\s+=\s*/(?:actuator|swagger-ui|\.env|debug)(?:/[^\s{]*)?\s*\{\s*$"),"Explicit debug route declaration; effective access control is not proven."),
    ("COOKIE_SAMESITE_NONE","MEDIUM",re.compile(r"""(?i)\b(?:server\.servlet\.session\.cookie\.same-site|session_cookie_samesite)\s*[:=]\s*['"]?none\b"""),"Explicit SameSite=None requires review of the cross-site session policy."),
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
            checks=RULES
            hsts=re.search(r"(?i)\bstrict-transport-security\b.*\bmax-age\s*=\s*([0-9]{1,12})(?![0-9])",line)
            if hsts and int(hsts[1])<31536000:
                checks=(*RULES,("HSTS_SHORT_MAX_AGE","MEDIUM",re.compile(r"."),"Explicit HSTS max-age below the one-year policy target; review effective response headers."))
            for rule,severity,pattern,message in checks:
                if pattern.search(line):
                    if len(findings)>=2000:return findings,True
                    findings.append({"rule_id":rule,"severity":severity,"file":path,"line":number,"description":message,"evidence":{"kind":"configuration_review_lead","matched_rule":rule},"confidence":"review_required"})
    return findings,truncated

def audit(root,ref=None):
    revision,items,skipped=tracked(root,ref,selected)
    findings,truncated=analyze_sources(items)
    report={"revision":revision,"findings":findings,"skipped":skipped,"truncated":truncated,"coverage":"Selected explicit single-line configuration patterns only. No assertion of effective TLS, headers, authentication, exposure or absence of vulnerabilities; no network probes."}
    return normalize_report(report,items,"security_perimeter","2","ConfigurationReviewLead")

class PerimeterAnalyzer(VeriOpsAnalyzer):
    name="security_perimeter"
    version="2"
    targets=("nginx.conf","*.conf","*.tf","*.yaml","*.yml","application.properties","Dockerfile")
    def analyze(self,root,revision):
        return audit(root,revision)

def recheck(root,base,ref):
    """Re-execute the same static rules on both committed artifacts.
    A cleared textual match is not proof of runtime security or release approval.
    """
    old_ref,old_items,old_skip=tracked(root,base,selected)
    new_ref,new_items,new_skip=tracked(root,ref,selected)
    before,old_cut=analyze_sources(old_items)
    after,new_cut=analyze_sources(new_items)
    prior=dict(old_items);current=dict(new_items)
    after_keys={(x["file"],x["rule_id"]) for x in after}
    rows=[]
    complete=not (old_skip or new_skip or old_cut or new_cut) and set(prior)<=set(current) and all(len(source)<=262144 for source in current.values())
    for path,rule in sorted({(x["file"],x["rule_id"]) for x in before}):
        if len(rows)>=1000:
            complete=False;break
        available=path in current and len(current[path])<=262144
        state="STILL_PRESENT" if (path,rule) in after_keys else "RULE_MATCH_CLEARED" if complete and available else "INCONCLUSIVE"
        row={"file":path,"rule_id":rule,"probe_id":"security_perimeter:2:"+rule,"before_text_sha256":hashlib.sha256(prior[path].encode()).hexdigest(),"after_text_sha256":hashlib.sha256(current[path].encode()).hexdigest() if available else None,"status":state}
        clean=redact_data(row)
        rows.append({**clean,"artifact_sha256":digest(clean)})
    return {"revision":new_ref,"base":old_ref,"baseline_files":len(prior),"candidate_files":len(current),"before_findings":len(before),"after_findings":len(after),"rechecks":rows,"complete_for_supported_scope":complete,"production_approved":False,"coverage":"Same static rule set re-executed on both revisions; cleared textual match is not RESOLVED."}



MAX_HEADER_BYTES=16384

def review_http_headers(raw):
    """Review one bounded HEAD response, never exporting header values."""
    if not isinstance(raw,bytes) or len(raw)>MAX_HEADER_BYTES or not raw.endswith(b"\r\n\r\n"):
        raise ValueError("Incomplete or oversized header block.")
    lines=raw[:-4].split(b"\r\n")
    status=re.fullmatch(rb"HTTP/1\.[01] ([2-5][0-9]{2})(?: [\x20-\x7e]*)?",lines[0])
    if not status or len(lines)>101:raise ValueError("Unsupported HTTP response.")
    fields={}
    for line in lines[1:]:
        name,sep,value=line.partition(b":")
        if not sep or not re.fullmatch(rb"[!#$%&'*+.^_\x60|~0-9A-Za-z-]+",name) or any((ch<32 and ch!=9) or ch==127 for ch in value):
            raise ValueError("Invalid HTTP header.")
        fields.setdefault(name.decode("ascii").lower(),[]).append(value.strip().decode("latin-1"))
    findings=[]
    def add(rule,severity):
        findings.append({"rule_id":rule,"severity":severity,"confidence":"HEURISTIC_UNVERIFIED"})
    def single(name):
        values=fields.get(name,[])
        if len(values)>1:raise ValueError("Ambiguous singleton header.")
        return values[0] if values else None
    hsts=single("strict-transport-security")
    if hsts is None:add("HSTS_MISSING","MEDIUM")
    else:
        directives=[v.strip().lower() for v in hsts.split(";") if v.strip()]
        ages=[v.split("=",1)[1].strip() for v in directives if re.match(r"^max-age\s*=",v)]
        if len(ages)!=1 or not re.fullmatch(r"[0-9]{1,12}",ages[0]):add("HSTS_INVALID","MEDIUM")
        elif int(ages[0])<31536000:add("HSTS_SHORT_MAX_AGE","MEDIUM")
        if "includesubdomains" not in directives:add("HSTS_SUBDOMAINS_MISSING","LOW")
    nosniff=single("x-content-type-options")
    if nosniff is None or nosniff.lower()!="nosniff":add("NOSNIFF_MISSING_OR_INVALID","MEDIUM")
    csp=fields.get("content-security-policy",[])
    if not csp:add("CSP_MISSING","MEDIUM")
    elif any(re.search(r"(?i)(?:^|[\s;])'(?:unsafe-inline|unsafe-eval)'(?:$|[\s;])",v) for v in csp):add("CSP_UNSAFE_DIRECTIVE","MEDIUM")
    frame=single("x-frame-options")
    frame_directives=[m.strip().lower() for v in csp for m in re.findall(r"(?i)(?:^|;)\s*frame-ancestors\s+([^;]+)",v)]
    restricted=any(v in {"\'none\'","\'self\'"} for v in frame_directives)
    if (frame is None or frame.upper() not in {"DENY","SAMEORIGIN"}) and not restricted:
        add("FRAME_POLICY_NOT_OBSERVED","MEDIUM")
    origin=single("access-control-allow-origin");credentials=single("access-control-allow-credentials")
    if origin=="*":add("CORS_WILDCARD_CREDENTIALS" if credentials is not None and credentials.lower()=="true" else "CORS_WILDCARD","MEDIUM")
    cookies=fields.get("set-cookie",[])
    counts={"observed":len(cookies),"secure_missing":0,"httponly_missing":0,"samesite_strict_or_lax_missing":0}
    for value in cookies:
        pieces=value.split(";")
        cookie_name,sep,_=pieces[0].strip().partition("=")
        if not sep or not re.fullmatch(r"[!#$%&\'*+.^_`|~0-9A-Za-z-]+",cookie_name):raise ValueError("Invalid Set-Cookie name.")
        attributes=[v.strip().lower() for v in pieces[1:] if v.strip()]
        names=[v.split("=",1)[0].strip() for v in attributes]
        if len(names)!=len(set(names)):raise ValueError("Ambiguous duplicate cookie attribute.")
        same=[v for v in attributes if v.split("=",1)[0].strip()=="samesite"]
        if same and not re.fullmatch(r"samesite\s*=\s*(strict|lax|none)",same[0]):add("COOKIE_SAMESITE_INVALID","MEDIUM")
        if same and re.fullmatch(r"samesite\s*=\s*none",same[0]) and "secure" not in attributes:add("COOKIE_SAMESITE_NONE_WITHOUT_SECURE","HIGH")
        if cookie_name.startswith("__Secure-") and "secure" not in attributes:add("COOKIE_SECURE_PREFIX_INVALID","MEDIUM")
        if cookie_name.startswith("__Host-") and ("secure" not in attributes or "path=/" not in attributes or "domain" in names):add("COOKIE_HOST_PREFIX_INVALID","MEDIUM")
        counts["secure_missing"]+=int("secure" not in attributes)
        counts["httponly_missing"]+=int("httponly" not in attributes)
        counts["samesite_strict_or_lax_missing"]+=int(not any(re.fullmatch(r"samesite\s*=\s*(strict|lax)",v) for v in attributes))
    if counts["secure_missing"]:add("COOKIE_SECURE_NOT_OBSERVED","MEDIUM")
    if counts["httponly_missing"]:add("COOKIE_HTTPONLY_NOT_OBSERVED","MEDIUM")
    if counts["samesite_strict_or_lax_missing"]:add("COOKIE_SAMESITE_REVIEW","LOW")
    result={"kind":"HTTPExchangeTrace","status":"HEADERS_OBSERVED","http_status":int(status[1]),"method":"HEAD","path":"/","findings":findings,"cookie_attribute_counts":counts,"coverage":"One TLS-authenticated root HEAD response. Header declarations are review leads; GET equivalence, redirects, body, origin reflection and session classification are not established."}
    return {**result,"artifact_sha256":digest(result)}

def _head_response(stream,hostname,port,timeout):
    """Fixed root HEAD request, bounded response headers, never follow redirects."""
    deadline=time.monotonic()+timeout
    stream.settimeout(timeout)
    stream.sendall(f"HEAD / HTTP/1.1\r\nHost: {hostname}:{port}\r\nConnection: close\r\n\r\n".encode("ascii"))
    data=bytearray()
    while len(data)<MAX_HEADER_BYTES:
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError("Header deadline exceeded.")
        stream.settimeout(remaining)
        chunk=stream.recv(min(2048,MAX_HEADER_BYTES-len(data)))
        if not chunk:break
        data.extend(chunk)
        end=data.find(b"\r\n\r\n")
        if end>=0:return bytes(data[:end+4])
    raise ValueError("Header block incomplete or exceeds budget.")

def _inspect_headers(tls,hostname,port,timeout):
    return review_http_headers(_head_response(tls,hostname,port,timeout))

def review_redirect(raw,hostname,https_port):
    """Evaluate a fixed root redirect; never expose or request Location."""
    from urllib.parse import urlsplit
    observed=review_http_headers(raw)
    locations=[]
    for line in raw[:-4].split(b"\r\n")[1:]:
        name,_,value=line.partition(b":")
        if name.lower()==b"location":locations.append(value.strip())
    if len(locations)>1:raise ValueError("Ambiguous Location.")
    exact=False
    if locations:
        try:
            location=locations[0].decode("ascii")
            if any(ord(ch)<=32 or ord(ch)>=127 for ch in location) or "\\" in location:
                raise ValueError("Unsupported Location syntax.")
            target=urlsplit(location)
            exact=(target.scheme=="https" and target.hostname==hostname.lower() and (target.port if target.port is not None else 443)==https_port and target.username is None and target.password is None and target.path in {"","/"} and not target.query and not target.fragment)
        except (UnicodeError,ValueError):exact=False
    passed=observed["http_status"] in {301,308} and exact
    payload={"kind":"HTTPExchangeTrace","method":"HEAD","path":"/","http_status":observed["http_status"],"status":"EXPECTED_REDIRECT_OBSERVED" if passed else "EXPECTED_REDIRECT_NOT_OBSERVED","production_approved":False,"coverage":"One root HTTP response; requires 301/308 and the explicitly selected HTTPS authority/root. No redirect followed; no other routes or browser behavior established."}
    return {**payload,"artifact_sha256":digest(payload)}


_probe_lock=threading.Lock()
_probe_last={}
def _admit_probe(target,rate):
    # One-token burst per target, process-local; an isolated external worker
    # must enforce its own cluster-wide job budget.
    now=time.monotonic()
    with _probe_lock:
        if target not in _probe_last and len(_probe_last)>=64:return False
        last=_probe_last.get(target)
        if last is not None and now-last<60/rate:return False
        _probe_last[target]=now
        return True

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
    required={"scope","address","port","hostname"}
    if not isinstance(policy,dict) or not required<=set(policy) or set(policy)-required-{"timeout_seconds","requests_per_minute","inspect_http_headers","http_redirect_port"} or policy["scope"]!="approved_loopback_fixture":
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
    timeout=policy.get("timeout_seconds",5);rate=policy.get("requests_per_minute",6)
    inspect_http=policy.get("inspect_http_headers",False)
    if type(inspect_http) is not bool:raise ValueError("Explicit boolean header-inspection option required.")
    if type(timeout) is not int or not 1<=timeout<=10 or type(rate) is not int or not 1<=rate<=60:
        raise ValueError("Invalid bounded probe policy.")
    redirect_port=policy.get("http_redirect_port")
    redirect_target=None
    if "http_redirect_port" in policy:
        if type(redirect_port) is not int or not 1<=redirect_port<=65535 or redirect_port==port:
            raise ValueError("Distinct approved HTTP port required.")
        redirect_target=f"[{address}]:{redirect_port}" if address=="::1" else f"{address}:{redirect_port}"
        if redirect_target not in {part.strip() for part in allowed.split(",")}:
            raise ValueError("HTTP redirect target is not explicitly allowlisted.")
    if not _admit_probe(target,rate):
        return {"policy_sha256":policy_sha256,"status":"rate_limited","coverage":"Process-local one-token probe budget."}
    context=ssl.create_default_context()
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name=False
    result={"policy_sha256":policy_sha256,"status":"unverified","coverage":"Single standard verified TLS handshake; no claim about other protocols, cipher support or application security."}
    try:
        family=socket.AF_INET6 if address=="::1" else socket.AF_INET
        with socket.socket(family,socket.SOCK_STREAM) as stream:
            stream.settimeout(timeout)
            stream.connect((address,port))
            with context.wrap_socket(stream,server_hostname=hostname) as tls:
                cert=tls.getpeercert()
                if not cert.get("subjectAltName"):
                    raise ValueError("Subject alternative name evidence required.")
                expires=ssl.cert_time_to_seconds(cert["notAfter"])
                days=int((expires-time.time())//86400)
                result.update(status="verified",san_hostname_verified=True,protocol=tls.version(),cipher=tls.cipher()[0],certificate_sha256=hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest(),days_to_expiry=days,expires_within_30_days=days<30,expiry_severity="CRITICAL" if days<7 else "MEDIUM" if days<30 else "INFO")
                if inspect_http:
                    try:result["http_headers"]=_inspect_headers(tls,hostname,port,timeout)
                    except (OSError,ValueError):
                        result["http_headers"]={"status":"INCOMPLETE_EVIDENCE","coverage":"Bounded root HEAD response unavailable or ambiguous."}
    except ssl.SSLCertVerificationError as exc:
        result.update(status="certificate_verification_failed",verify_code=exc.verify_code)
    except (OSError,ValueError,KeyError):
        result["status"]="handshake_unavailable"
    if redirect_target is not None:
        if result["status"]!="verified":
            result["http_redirect"]={"status":"INCOMPLETE_EVIDENCE"}
        elif not _admit_probe(redirect_target,rate):
            result["http_redirect"]={"status":"rate_limited"}
        else:
            try:
                with socket.socket(family,socket.SOCK_STREAM) as stream:
                    stream.settimeout(timeout)
                    stream.connect((address,redirect_port))
                    result["http_redirect"]=review_redirect(_head_response(stream,hostname,redirect_port,timeout),hostname,port)
            except (OSError,ValueError):
                result["http_redirect"]={"status":"INCOMPLETE_EVIDENCE"}
    result["evidence_kind"]="TLSHandshakeTrace"
    result["artifact_sha256"]=digest(result)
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
    return 0 if result["status"]=="verified" and result.get("http_headers",{}).get("status")!="INCOMPLETE_EVIDENCE" and result.get("http_redirect",{}).get("status","EXPECTED_REDIRECT_OBSERVED")=="EXPECTED_REDIRECT_OBSERVED" else 1

if __name__=="__main__":raise SystemExit(main())
