"""Privacy-minimal incident reproduction for one explicitly reviewed Python recipe.

The operator supplies structured frame metadata, not production payloads.
Never executes repository source or publishes inferred remediation.
"""
import ast
import hashlib
import re
import subprocess
from pathlib import PurePosixPath
from .analysis_context import analysis_scope
from .assurance_models import VeriOpsAnalyzer,digest,bind_findings
from .lineage_parsers import IDENT,safe_path,source_ref
from .privacy_leak_guard import classification
from .production_acceptance import _decode
from .security import redact_data,redact_secrets
from .tracked import tracked

MANIFEST="veriops-incident.json"
VERSION="1"

def sanitize_frame(raw):
    """Project onto a strict metadata allowlist; discard all messages and values.

    No raw trace, request payload, headers, user identifiers or exception text
    is retained. This is not an arbitrary free-text PII redactor.
    """
    if not isinstance(raw,dict):raise ValueError("Structured frame required.")
    frame={k:raw.get(k) for k in ("revision","file","line","exception")}
    if not isinstance(frame["revision"],str) or not re.fullmatch(r"[a-f0-9]{40}",frame["revision"]) or not safe_path(frame["file"]) or not frame["file"].startswith("src/") or not frame["file"].endswith(".py") or type(frame["line"]) is not int or not 1<=frame["line"]<=262144 or frame["exception"]!="KeyError":
        raise ValueError("Unsupported sanitized frame metadata.")
    if redact_data(frame)!=frame:raise ValueError("Sensitive metadata refused.")
    return frame

def _pattern(fn):
    # No imports, decorators, annotations, defaults or other body statements
    # are synthesized into the test. The reviewed contract must define
    # missing-key behavior; a stack trace alone does not define correctness.
    if not isinstance(fn,ast.FunctionDef) or fn.decorator_list or fn.returns or fn.args.posonlyargs or fn.args.kwonlyargs or fn.args.vararg or fn.args.kwarg or fn.args.defaults or len(fn.args.args)!=1 or fn.args.args[0].annotation or len(fn.body)!=1:return None
    node=fn.body[0]
    if not isinstance(node,ast.Return) or not isinstance(node.value,ast.Subscript):return None
    value=node.value;arg=fn.args.args[0].arg
    if not isinstance(value.value,ast.Name) or value.value.id!=arg or not isinstance(value.slice,ast.Constant) or not isinstance(value.slice.value,str):return None
    key=value.slice.value
    if not re.fullmatch(IDENT,key) or classification(key) is not None or redact_secrets(key)!=key:return None
    return arg,key,node.lineno

def _parse(source):
    tree=ast.parse(source)
    if sum(1 for _ in ast.walk(tree))>20000:raise ValueError("AST budget.")
    return tree

def _module(path):
    parts=PurePosixPath(path).with_suffix("").parts[1:]
    if not parts or parts[-1]=="__init__" or not all(re.fullmatch(IDENT,p) for p in parts):raise ValueError("Unsupported import path.")
    return ".".join(parts)

def synthesize(root,ref,frame,reviewed_contract):
    clean=sanitize_frame(frame)
    if clean["revision"]!=ref or reviewed_contract!="missing_optional_key_returns_none":
        raise ValueError("Matching revision and explicit reviewed missing-key contract required.")
    _,items,skipped=tracked(root,ref,lambda p:p.endswith(".py") and p.startswith("src/"))
    sources=dict(items);path=clean["file"]
    if path not in sources:raise ValueError("Frame source unavailable.")
    source=sources[path]
    tree=_parse(source)
    hits=[(fn,pattern) for fn in tree.body if (pattern:=_pattern(fn)) and pattern[2]==clean["line"]]
    if len(hits)!=1:raise ValueError("No unique supported root-cause pattern.")
    fn,(_,key,line)=hits[0]
    if not re.fullmatch(IDENT,fn.name):raise ValueError("Unsupported function.")
    module=_module(path)
    # Only grammar-validated identifiers and a public synthetic literal are
    # inserted; never interpolate raw trace or payload text into executable code.
    test=("from "+module+" import "+fn.name+" as subject\n\n"
          "def test_incident_missing_optional_key():\n"
          "    assert subject({}) is None\n\n"
          "def test_incident_existing_value_preserved():\n"
          "    assert subject({"+repr(key)+": 42}) == 42\n")
    if redact_secrets(test)!=test:raise ValueError("Sensitive test source refused.")
    siblings=[];incomplete=bool(skipped)
    for file,text in sorted(items):
        try:parsed=_parse(text)
        except (ValueError,SyntaxError,RecursionError):
            incomplete=True;continue
        for other in parsed.body:
            pattern=_pattern(other)
            if not pattern or (file==path and other.lineno==fn.lineno):continue
            if len(siblings)>=200:incomplete=True;break
            location=redact_data(source_ref("SERVICE",file,text,pattern[2]))
            evidence={"kind":"ASTNodeRef","probe_id":"incident_synthesizer:1:OPTIONAL_KEY_DIRECT_ACCESS","location":location}
            siblings.append({"rule_id":"INCIDENT_SIBLING_KEY_ACCESS","severity":"MEDIUM","file":location["file"],"line":location["line"],"confidence":"HEURISTIC_UNVERIFIED","automatic_candidate":False,"status":"DETECTED","evidence":[{**evidence,"artifact_sha256":digest(evidence)}],"description":"Similar direct dictionary lookup; expected behavior and dataflow require independent review."})
    proof={"kind":"SanitizedTraceArtifact","frame":clean,"source":source_ref("SERVICE",path,source,line),"reviewed_contract":reviewed_contract,"test_sha256":hashlib.sha256(test.encode()).hexdigest(),"status":"TEST_EXECUTION_REQUIRED"}
    return {"revision":ref,"schema_version":1,"kind":"SynthesizedIncidentTest","analyzer":"incident_synthesizer","analyzer_version":VERSION,"findings":bind_findings(siblings,ref,"incident_synthesizer",VERSION),"test_source":test,"evidence":{**proof,"artifact_sha256":digest(proof)},"coverage_incomplete":incomplete,"production_approved":False,"red_verified":False,"green_verified":False,"coverage":"Narrow reviewed Python direct dict subscript recipe. Test is generated but not executed; production behavior and sibling fixes are not proven."}

class IncidentAnalyzer(VeriOpsAnalyzer):
    name="incident_synthesizer"
    version=VERSION
    targets=(MANIFEST,"src/**/*.py")
    def analyze(self,root,revision):
        with analysis_scope(root,revision):
            _,items,skip=tracked(root,revision,lambda p:p==MANIFEST)
            try:
                if skip or len(items)!=1:raise ValueError("Manifest required.")
                spec=_decode(items[0][1])
                if not isinstance(spec,dict) or set(spec)!={"frame","reviewed_contract"}:raise ValueError("Invalid incident manifest.")
                if not isinstance(spec["frame"],dict) or set(spec["frame"])!={"revision","file","line","exception"}:
                    raise ValueError("Only sanitized frame metadata may be committed.")
                frame=sanitize_frame(spec["frame"])
                origin=frame["revision"]
                from .projects import git
                # The manifest can be committed after the incident. Preserve the
                # original revision identity and require unchanged frame bytes.
                git(root,"merge-base","--is-ancestor",origin,revision)
                _,old,old_skip=tracked(root,origin,lambda p:p==frame["file"])
                _,new,new_skip=tracked(root,revision,lambda p:p==frame["file"])
                if old_skip or new_skip or len(old)!=1 or old!=new:
                    raise ValueError("Incident frame differs from selected source.")
                result=synthesize(root,origin,frame,spec["reviewed_contract"])
                return {**result,"revision":revision,"incident_source_revision":origin}
            except (ValueError,TypeError,KeyError,SyntaxError,RecursionError,subprocess.SubprocessError):
                return {"revision":revision,"analyzer":self.name,"analyzer_version":VERSION,"kind":"SynthesizedIncidentTest","findings":[],"status":"REPRODUCTION_REQUIRED","production_approved":False,"red_verified":False,"green_verified":False,"coverage":"Missing or unsupported reviewed sanitized incident metadata. No raw trace persisted and no test synthesized."}
