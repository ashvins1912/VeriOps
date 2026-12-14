"""Offline, revision-bound dependency review. No target package execution.

Artifact integrity is not publisher identity or vulnerability clearance.
Unsupported ecosystems and unverified package contents remain explicit gaps.
"""
from __future__ import annotations

import ast
import base64
import hashlib
import re
from pathlib import PurePosixPath

from .analysis_context import analysis_scope
from .assurance_models import digest
from .production_acceptance import _decode, canonical
from .security import redact_data
from .projects import git
from .tracked import tracked

MAX_SOURCE = 262144
MAX_PACKAGES = 2000
MAX_ARTIFACT = 32 * 1024 * 1024
NAME = re.compile(r"(?:@[a-z0-9_.-]+/)?[a-z0-9][a-z0-9_.-]{0,127}")
VERSION = re.compile(r"[0-9][0-9A-Za-z.+!_-]{0,127}")
REVISION = re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
LIFECYCLE = {"preinstall","install","postinstall","prepare","preprepare","postprepare","prepack","postpack","prepublish","prepublishOnly"}
DEP_FIELDS = ("dependencies","devDependencies","optionalDependencies","peerDependencies")

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def _source(text):
    require(type(text) is str and 0 < len(text.encode("utf-8")) <= MAX_SOURCE and "\ufffd" not in text and "\x00" not in text, "invalid_source")
    return text

def _object(text):
    value = _decode(_source(text))
    require(type(value) is dict, "invalid_json_object")
    return value

def _name(name):
    return type(name) is str and NAME.fullmatch(name) is not None and all(x not in {".",".."} for x in name.split("/"))

def _version(version):
    return type(version) is str and VERSION.fullmatch(version) is not None

def _sri(value):
    require(type(value) is str and re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==",value) is not None,"invalid_npm_integrity")
    raw=base64.b64decode(value[7:],validate=True)
    require(len(raw)==64 and base64.b64encode(raw).decode("ascii")==value[7:],"noncanonical_integrity")
    return raw.hex()

def _loc(path,source,line=None):
    row={"file":path,"source_text_sha256":hashlib.sha256(source.encode()).hexdigest()}
    if line is not None:row["line"]=line
    return row

def npm_inventory(manifest,lock,*,directory="frontend"):
    """Strict npm v3 registry artifact identity and root manifest/lock matching."""
    m,l=_object(manifest),_object(lock)
    packages=l.get("packages")
    require(type(l.get("lockfileVersion")) is int and l["lockfileVersion"]==3 and type(packages) is dict and "" in packages and 1<=len(packages)<=MAX_PACKAGES+1,"unsupported_npm_lock")
    root=packages[""]
    require(type(root) is dict and _name(m.get("name")) and _version(m.get("version")),"invalid_npm_root")
    for field in ("name","version",*DEP_FIELDS,"engines"):
        default=None if field in {"name","version"} else {}
        require(m.get(field,default)==root.get(field,default),"npm_manifest_lock_drift")
    for field in DEP_FIELDS:
        declared=m.get(field,{})
        require(type(declared) is dict and len(declared)<=MAX_PACKAGES,"invalid_dependency_declaration")
        for name,spec in declared.items():
            require(_name(name) and type(spec) is str and 0<len(spec)<=128 and re.fullmatch(r"[0-9A-Za-z.*^~<>=| +_-]+",spec) is not None,"unsupported_dependency_spec")
            require("node_modules/"+name in packages,"missing_direct_lock_entry")
            if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",spec):
                require(type(packages["node_modules/"+name]) is dict and packages["node_modules/"+name].get("version")==spec,"direct_version_mismatch")
    rows=[]
    for path,row in sorted(packages.items()):
        if path=="":continue
        require(type(path) is str and len(path)<=512 and path.startswith("node_modules/") and type(row) is dict and not row.get("link") and not row.get("inBundle"),"unsupported_lock_entry")
        segments=path.split("node_modules/")[1:]
        require(all(_name(s.rstrip("/")) for s in segments) and all(s.endswith("/") for s in segments[:-1]),"invalid_lock_path")
        name=segments[-1]
        version=row.get("version")
        require(_name(name) and row.get("name",name)==name and _version(version),"invalid_package_identity")
        expected="https://registry.npmjs.org/"+name+"/-/"+name.split("/")[-1]+"-"+version+".tgz"
        require(row.get("resolved")==expected,"registry_identity_mismatch")
        integrity=_sri(row.get("integrity"))
        flag=row.get("hasInstallScript",False)
        require(type(flag) is bool,"invalid_install_script_flag")
        rows.append({"ecosystem":"npm","name":name,"version":version,"location":directory+"/"+path,
                     "algorithm":"sha512","hashes":[integrity],"registry":"registry.npmjs.org",
                     "install_script_declared":flag,"coordinate":_loc(directory+"/package-lock.json",lock)})
    scripts=m.get("scripts",{})
    require(type(scripts) is dict and len(scripts)<=128,"invalid_scripts")
    hooks=[]
    for key,value in sorted(scripts.items()):
        require(type(key) is str and type(value) is str and len(value)<=8192,"invalid_script")
        if key in LIFECYCLE:
            hooks.append({"hook":key,"script_sha256":hashlib.sha256(value.encode()).hexdigest(),
                          "coordinate":_loc(directory+"/package.json",manifest)})
    return rows,hooks

def python_inventory(source,*,path="requirements.txt"):
    """Exact version and SHA-256 wheel/archive pins, not installation proof."""
    _source(source)
    rows=[]
    names=set()
    for line_number,line in enumerate(source.splitlines(),1):
        line=line.strip()
        if not line or line.startswith("#"):continue
        match=re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9_.-]{0,127})==([0-9][0-9A-Za-z.+!_-]{0,127})((?:[ \t]+--hash=sha256:[a-f0-9]{64}){1,16})",line)
        require(match is not None,"unsupported_or_unhashed_python_requirement")
        name=re.sub(r"[-_.]+","-",match[1]).lower()
        require(name not in names and len(rows)<MAX_PACKAGES,"duplicate_or_oversized_python_lock")
        names.add(name)
        hashes=re.findall(r"--hash=sha256:([a-f0-9]{64})",match[3])
        require(len(set(hashes))==len(hashes),"duplicate_artifact_hash")
        rows.append({"ecosystem":"pypi","name":name,"version":match[2],"location":path+":"+name,
                     "algorithm":"sha256","hashes":sorted(hashes),"registry":"unverified",
                     "install_script_declared":False,"coordinate":_loc(path,source,line_number)})
    require(bool(rows),"empty_python_lock")
    return rows

def python_setup_hooks(source,path="setup.py"):
    """Detect explicit setup hook declarations; never import setup.py."""
    tree=ast.parse(_source(source))
    require(sum(1 for _ in ast.walk(tree))<=10000,"setup_ast_budget")
    return [{"hook":"cmdclass","coordinate":_loc(path,source,node.lineno)}
            for node in ast.walk(tree) if isinstance(node,ast.Call)
            and any(kw.arg=="cmdclass" for kw in node.keywords)
            and (isinstance(node.func,ast.Name) and node.func.id=="setup" or
                 isinstance(node.func,ast.Attribute) and node.func.attr=="setup")]

def verify_artifact_bytes(entry: dict, artifact: bytes) -> dict:
    """Verify caller-supplied bytes against an independently selected lock row."""
    require(type(entry) is dict and entry.get("algorithm") in {"sha256","sha512"},"invalid_artifact_identity")
    require(type(artifact) is bytes and 0<len(artifact)<=MAX_ARTIFACT,"artifact_size_budget")
    algorithm=entry["algorithm"]
    hashes=entry.get("hashes")
    width=64 if algorithm=="sha256" else 128
    require(type(hashes) is list and 1<=len(hashes)<=16 and all(type(x) is str and re.fullmatch(r"[a-f0-9]{"+str(width)+"}",x) for x in hashes),"invalid_expected_hash")
    require(_name(entry.get("name")) and _version(entry.get("version")),"invalid_artifact_identity")
    observed=hashlib.new(algorithm,artifact).hexdigest()
    result={"name":entry["name"],"version":entry["version"],"algorithm":algorithm,
            "artifact_digest":observed,"bytes":len(artifact),"integrity_verified":observed in hashes,
            "publisher_verified":False,"production_approved":False}
    return {**result,"evidence_sha256":digest(result)}

def _review(before,after):
    old={row["location"]:row for row in before}
    new={row["location"]:row for row in after}
    changes=[]
    for key in sorted(old.keys()|new.keys()):
        a,b=old.get(key),new.get(key)
        if a and b:
            fields=("name","version","hashes","registry","install_script_declared")
            if all(a[x]==b[x] for x in fields):continue
            kind="ARTIFACT_DRIFT" if a["name"]==b["name"] and a["version"]==b["version"] and a["hashes"]!=b["hashes"] else "CHANGED"
        else:kind="ADDED" if b else "REMOVED"
        changes.append({"kind":kind,"before":a,"after":b,"confidence":"HEURISTIC_UNVERIFIED"})
    return changes

def _snapshot(root,revision,npm_dirs,python_locks):
    rows=[];hooks=[];gaps=[]
    wanted={p+"/"+f for p in npm_dirs for f in ("package.json","package-lock.json")}|set(python_locks)
    with analysis_scope(root,revision):
        _,items,skipped=tracked(root,revision,lambda p:p in wanted or PurePosixPath(p).name in {"setup.py","pom.xml","go.mod"})
    sources=dict(items)
    if skipped:gaps.append({"reason":"skipped_source","count":skipped})
    for folder in npm_dirs:
        try:
            entries,found=npm_inventory(sources[folder+"/package.json"],sources[folder+"/package-lock.json"],directory=folder)
            require(len(rows)+len(entries)<=MAX_PACKAGES,"package_budget")
            rows.extend(entries);hooks.extend(found)
        except (KeyError,ValueError,TypeError,RecursionError):
            gaps.append({"reason":"missing_invalid_or_unsupported_npm_lock","scope":folder})
    for path in python_locks:
        try:
            entries=python_inventory(sources[path],path=path)
            require(len(rows)+len(entries)<=MAX_PACKAGES,"package_budget")
            rows.extend(entries)
        except (KeyError,ValueError,TypeError,RecursionError):
            gaps.append({"reason":"missing_invalid_or_unhashed_python_lock","scope":path})
    for path,source in sorted(items):
        name=PurePosixPath(path).name
        if name in {"pom.xml","go.mod"}:
            gaps.append({"reason":"unsupported_ecosystem","scope":path})
        elif name=="setup.py":
            try:hooks.extend(python_setup_hooks(source,path))
            except (ValueError,SyntaxError,RecursionError):gaps.append({"reason":"unsupported_setup_source","scope":path})
    return rows,hooks,gaps

def audit(root,base,revision,*,npm_dirs=("frontend",),python_locks=("constraints/ci-linux-py3.12-hashed.txt",)):
    for ref in (base,revision):
        require(type(ref) is str and REVISION.fullmatch(ref) is not None,"immutable_commit_required")
        require(git(root,"rev-parse","--verify",ref+"^{commit}").decode("ascii").strip()==ref,"immutable_commit_required")
    for paths in (npm_dirs,python_locks):
        require(type(paths) is tuple and len(paths)<=16 and len(set(paths))==len(paths),"invalid_scope")
        require(all(type(p) is str and len(p)<=200 and re.fullmatch(r"[A-Za-z0-9_./-]+",p) and all(x not in {"",".",".."} for x in p.split("/")) for p in paths),"invalid_scope")
    require(bool(npm_dirs or python_locks),"empty_scope")
    old,old_hooks,old_gaps=_snapshot(root,base,npm_dirs,python_locks)
    new,new_hooks,new_gaps=_snapshot(root,revision,npm_dirs,python_locks)
    changes=_review(old,new)
    previous={digest(h) for h in old_hooks}
    hooks=[h for h in new_hooks if digest(h) not in previous]
    # Lock metadata does not reveal all install hooks inside package archives.
    result={"schema_version":1,"analyzer":"supply_chain_shield","revision":revision,"base":base,
            "changes":changes,"new_or_changed_hooks":hooks,"install_script_leads":[r for r in new if r["install_script_declared"]],
            "unresolved":[{"revision":base,**g} for g in old_gaps]+[{"revision":revision,**g} for g in new_gaps],
            "before_packages":len(old),"after_packages":len(new),
            "complete_for_supported_scope":not(old_gaps or new_gaps),
            "publisher_provenance_verified":False,"production_approved":False,
            "coverage":"Selected committed npm v3 and exact hashed Python locks; declared lifecycle metadata and setup cmdclass only. No publisher trust, transitive script inspection, vulnerability clearance or target execution."}
    require(redact_data(result)==result,"sensitive_review_metadata")
    require(len(canonical(result))<=4*1024*1024,"report_budget")
    return {**result,"artifact_sha256":digest(result)}


def verify_reviewed_provenance(statement, signature: bytes, trusted_key: bytes, *,
                               expected_revision: str, expected_issuer: str,
                               entry: dict, artifact: bytes) -> dict:
    """Verify a detached review signature and exact artifact bytes.

    The public key and issuer must come from the independent trust store.
    This is a local review attestation, not upstream registry or SLSA provenance.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    require(type(expected_revision) is str and REVISION.fullmatch(expected_revision) is not None,"immutable_commit_required")
    require(type(expected_issuer) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,96}",expected_issuer) is not None,"invalid_issuer")
    require(type(trusted_key) is bytes and len(trusted_key)==32 and type(signature) is bytes and len(signature)==64,"invalid_signature_material")
    observed=verify_artifact_bytes(entry,artifact)
    require(observed["integrity_verified"],"artifact_integrity_mismatch")
    expected={"schema_version":1,"revision":expected_revision,"issuer":expected_issuer,
              "ecosystem":entry.get("ecosystem"),"name":entry["name"],"version":entry["version"],
              "algorithm":entry["algorithm"],"artifact_digest":observed["artifact_digest"]}
    require(expected["ecosystem"] in {"npm","pypi"} and type(statement) is dict
            and type(statement.get("schema_version")) is int and statement==expected,"provenance_subject_mismatch")
    message=b"VeriOps/dependency-review/v1\x00"+canonical(expected)
    try:
        Ed25519PublicKey.from_public_bytes(trusted_key).verify(signature,message)
    except (InvalidSignature,ValueError) as exc:
        raise ValueError("invalid_review_signature") from exc
    body={**expected,"review_signature_verified":True,"publisher_verified":False,"production_approved":False}
    return {**body,"evidence_sha256":digest(body)}
