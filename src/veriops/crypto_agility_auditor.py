"""Context-bound crypto review; static leads, never key rotation or PQC certification."""
from __future__ import annotations
import ast
import re
from hashlib import sha256
from pathlib import PurePosixPath
from .assurance_models import digest
from .analysis_context import analysis_scope, parse_source
from .projects import git
from .tracked import tracked
from .semantic_index import _module_bindings, _BindingWrites

MAX_FILES=128
MAX_BYTES=2*1024*1024
MAX_FINDINGS=500
REV=re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
PQC_SIGN="Inventory signature consumers; evaluate interoperable ML-DSA (FIPS 204) and reviewed protocol support before staged migration."
PQC_KEM="Inventory long-lived confidentiality; evaluate interoperable hybrid key establishment using ML-KEM (FIPS 203), including ML-KEM-768 where approved."
HASH_RECOMMEND="Use SHA-256 or SHA-384 for cryptographic hashing; use a dedicated password KDF for passwords."
TLS_RECOMMEND="Use TLS 1.2 or 1.3 with current authenticated cipher suites; prefer TLS 1.3 where supported (RFC 9325)."
JWT_RECOMMEND="Require a configured algorithm allowlist and verified signatures, issuer and audience (RFC 8725)."

def _scan_python(source, emit, gap):
    tree=parse_source(source)
    if sum(1 for _ in ast.walk(tree))>20000:raise ValueError("ast_budget")
    writes,_,wildcard=_module_bindings(tree)
    if wildcard:gap("wildcard_import");return
    names={}
    for n in tree.body:
        if isinstance(n,ast.Import):
            for a in n.names:
                local=a.asname or a.name.split(".")[0]
                if writes[local]==1:names[local]=a.name if a.asname else local
        if isinstance(n,ast.ImportFrom) and not n.level and n.module:
            for a in n.names:
                local=a.asname or a.name
                if writes[local]==1:names[local]=n.module+"."+a.name
    def dotted(n,shadow):
        if isinstance(n,ast.Name):return names.get(n.id,"") if n.id not in shadow else ""
        if isinstance(n,ast.Attribute):
            base=dotted(n.value,shadow)
            return base+"."+n.attr if base else ""
        return ""
    def inspect(n,shadow):
        if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)):
            local=_BindingWrites()
            for stmt in n.body:local.visit(stmt)
            shadow=shadow|set(local.counts)|{a.arg for a in ast.walk(n.args) if isinstance(a,ast.arg)}
            shadow|={name for v in ast.walk(n) if isinstance(v,(ast.Global,ast.Nonlocal)) for name in v.names}
            for child in n.body:inspect(child,shadow)
            return
        if isinstance(n,(ast.ClassDef,ast.Lambda,ast.ListComp,ast.DictComp,ast.SetComp,ast.GeneratorExp)):
            gap("unsupported_python_scope");return
        if isinstance(n,ast.Call):
            name=dotted(n.func,shadow)
            keywords={k.arg:k.value for k in n.keywords}
            if name.startswith(("hashlib.","jwt.","cryptography.","ssl.")):
                if None in keywords:gap("dynamic_crypto_arguments")
            if name in {"hashlib.md5","hashlib.sha1","hashlib.new"}:
                algorithm=name.rsplit(".",1)[1]
                if algorithm=="new":
                    if n.args and isinstance(n.args[0],ast.Constant) and isinstance(n.args[0].value,str):
                        algorithm=n.args[0].value.lower().replace("-","")
                    else:gap("dynamic_hash_algorithm");algorithm=""
                if algorithm in {"md5","sha1"}:
                    flag=keywords.get("usedforsecurity")
                    if not (isinstance(flag,ast.Constant) and flag.value is False):
                        emit(n.lineno,"LEGACY_HASH",algorithm.upper(),"LEGACY_SECURITY_REVIEW","HIGH",HASH_RECOMMEND)
            if name in {"jwt.encode","jwt.decode"}:
                if name=="jwt.decode":
                    opt=keywords.get("options")
                    if isinstance(opt,ast.Dict) and any(isinstance(k,ast.Constant) and k.value=="verify_signature" and isinstance(v,ast.Constant) and v.value is False for k,v in zip(opt.keys,opt.values)):
                        emit(n.lineno,"JWT_SIGNATURE_DISABLED","none","LEGACY_SECURITY_REVIEW","HIGH",JWT_RECOMMEND)
                value=keywords.get("algorithm" if name=="jwt.encode" else "algorithms")
                choices=[value] if isinstance(value,ast.Constant) else value.elts if isinstance(value,(ast.List,ast.Tuple)) else []
                if not choices or not all(isinstance(v,ast.Constant) and isinstance(v.value,str) for v in choices):
                    gap("dynamic_jwt_algorithm")
                else:
                    for v in choices:
                        alg=v.value.upper()
                        if alg=="NONE":emit(n.lineno,"JWT_UNSIGNED","none","LEGACY_SECURITY_REVIEW","HIGH",JWT_RECOMMEND)
                        elif alg in {"RS256","RS384","RS512","PS256","PS384","PS512","ES256","ES384","ES512","EDDSA"}:
                            emit(n.lineno,"JWT_PQC_MIGRATION",alg,"QUANTUM_MIGRATION","INFO",PQC_SIGN)
            if name in {"cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key","cryptography.hazmat.primitives.asymmetric.ec.generate_private_key","cryptography.hazmat.primitives.asymmetric.dsa.generate_private_key","cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.generate"}:
                alg="RSA" if ".rsa." in name else "ECDSA/ECDH" if ".ec." in name else "DSA" if ".dsa." in name else "Ed25519"
                size=keywords.get("key_size")
                if alg in {"RSA","DSA"} and isinstance(size,ast.Constant) and type(size.value) is int and size.value<2048:
                    emit(n.lineno,"LEGACY_KEY_SIZE",alg,"LEGACY_SECURITY_REVIEW","HIGH","Use an approved key size and plan crypto-agility; do not rotate keys automatically.")
                emit(n.lineno,"PUBLIC_KEY_PQC_MIGRATION",alg,"QUANTUM_MIGRATION","INFO",PQC_SIGN+" "+PQC_KEM)
            if name in {"cryptography.hazmat.primitives.ciphers.modes.ECB","cryptography.hazmat.primitives.ciphers.algorithms.ARC4","cryptography.hazmat.decrepit.ciphers.algorithms.ARC4","cryptography.hazmat.primitives.ciphers.algorithms.TripleDES","cryptography.hazmat.decrepit.ciphers.algorithms.TripleDES"}:
                emit(n.lineno,"LEGACY_CIPHER",name.rsplit(".",1)[1],"LEGACY_SECURITY_REVIEW","HIGH","Use reviewed authenticated encryption such as AES-GCM with unique nonces and key management.")
        for child in ast.iter_child_nodes(n):inspect(child,shadow)
    for n in tree.body:inspect(n,set())

def _scan_config(path,source,emit,gap):
    # Restricted single-line configuration grammar. Do not interpret templates,
    # commented directives, heredocs, or provider effective runtime settings.
    in_kms=False
    for line,raw in enumerate(source.splitlines(),1):
        text=raw.strip()
        if not text or text.startswith(("#","//",";")):continue
        if text.startswith(("/*","<<")) or "/*" in text:
            gap("unsupported_config_syntax");return
        if path.endswith(".tf"):
            if re.fullmatch(r'resource\s+"aws_kms_key"\s+"[A-Za-z0-9_-]+"\s*\{',text):
                in_kms=True;continue
            if text=="}":in_kms=False;continue
            if in_kms and "{" in text:
                gap("nested_kms_configuration");in_kms=False;continue
            if in_kms and re.match(r"(?:customer_master_key_spec|key_spec)\s*=",text):
                m=re.fullmatch(r'(?:customer_master_key_spec|key_spec)\s*=\s*"([A-Z0-9_]+)"',text)
                if not m:gap("dynamic_kms_key_spec");continue
                alg=m[1]
                if alg.startswith(("RSA_","ECC_")):
                    emit(line,"KMS_PQC_MIGRATION",alg,"QUANTUM_MIGRATION","INFO",PQC_SIGN+" "+PQC_KEM)
            continue
        m=re.fullmatch(r"ssl_protocols\s+([A-Za-z0-9. \t]+);",text)
        if m:
            for alg in m[1].split():
                if alg in {"TLSv1","TLSv1.0","TLSv1.1","SSLv2","SSLv3"}:
                    emit(line,"TLS_LEGACY_PROTOCOL",alg,"LEGACY_SECURITY_REVIEW","HIGH",TLS_RECOMMEND)
            continue
        m=re.fullmatch(r"""ssl_ciphers\s+['"]?([A-Za-z0-9_:+!@.-]+)['"]?;""",text)
        if m:
            for alg in m[1].split(":"):
                if alg in {"RC4","3DES","DES","NULL","EXPORT","aNULL","eNULL"}:
                    emit(line,"TLS_LEGACY_CIPHER",alg,"LEGACY_SECURITY_REVIEW","HIGH",TLS_RECOMMEND)
            continue
        if re.match(r"ssl_(?:protocols|ciphers)\b",text):gap("dynamic_tls_configuration")
        m=re.fullmatch(r"""jwt[._-]algorithm\s*[:=]\s*['"]?([A-Za-z0-9]+)['"]?""",text)
        if m:
            alg=m[1].upper()
            if alg=="NONE":emit(line,"JWT_UNSIGNED","none","LEGACY_SECURITY_REVIEW","HIGH",JWT_RECOMMEND)
            elif alg in {"RS256","RS384","RS512","PS256","PS384","PS512","ES256","ES384","ES512","EDDSA"}:
                emit(line,"JWT_PQC_MIGRATION",alg,"QUANTUM_MIGRATION","INFO",PQC_SIGN)
        elif re.match(r"jwt[._-]algorithm\s*[:=]",text):gap("dynamic_jwt_algorithm")

def analyze_sources(revision,items,*,skipped=0):
    if type(revision) is not str or not REV.fullmatch(revision):raise ValueError("Immutable revision required.")
    findings=[];unresolved=[];seen=set();used=0
    for index,(path,source) in enumerate(items):
        if index>=MAX_FILES:unresolved.append({"reason":"file_budget"});break
        if type(path) is not str or len(path)>240 or not re.fullmatch(r"[A-Za-z0-9_./-]+",path) or any(x in {"",".",".."} for x in path.split("/")) or path in seen:raise ValueError("Invalid source identity.")
        seen.add(path)
        if type(source) is not str or "\ufffd" in source or len(source.encode())>262144:
            unresolved.append({"file":path,"reason":"invalid_source"});continue
        used+=len(source.encode())
        if used>MAX_BYTES:unresolved.append({"reason":"source_budget"});break
        source_hash=sha256(source.encode()).hexdigest()
        def gap(reason):
            row={"file":path,"reason":reason}
            if row not in unresolved:unresolved.append(row)
        def emit(line,rule,alg,category,severity,recommendation):
            if len(findings)>=MAX_FINDINGS:gap("finding_budget");return
            body={"revision":revision,"file":path,"line":line,"source_text_sha256":source_hash,"rule_id":rule,
                  "algorithm":alg,"classification":category,"severity":severity,"recommendation":recommendation,
                  "confidence":"HEURISTIC_UNVERIFIED","automatic_candidate":False}
            row={**body,"evidence_sha256":digest(body)}
            if row not in findings:findings.append(row)
        try:
            if path.endswith(".py"):_scan_python(source,emit,gap)
            else:_scan_config(path,source,emit,gap)
        except (SyntaxError,ValueError,RecursionError):gap("unsupported_source")
    if skipped:unresolved.append({"reason":"skipped_source","count":skipped})
    body={"revision":revision,"schema_version":1,"analyzer":"crypto_agility_auditor","findings":findings,"unresolved":unresolved,
          "complete_for_supported_scope":not unresolved,"production_approved":False,
          "coverage":"Bounded imported Python crypto calls, literal nginx directives, flat JWT settings and simple Terraform KMS declarations. Not runtime crypto inventory, secret discovery, provider capability or migration certification."}
    return {**body,"artifact_sha256":digest(body)}

def audit(root,revision):
    if type(revision) is not str or not REV.fullmatch(revision) or git(root,"rev-parse","--verify",revision+"^{commit}").decode().strip()!=revision:raise ValueError("Immutable commit required.")
    with analysis_scope(root,revision):
        _,items,skipped=tracked(root,revision,lambda p:p.endswith((".py",".tf",".conf",".properties",".yaml",".yml")) or PurePosixPath(p).name=="nginx.conf")
        return analyze_sources(revision,items,skipped=skipped)
