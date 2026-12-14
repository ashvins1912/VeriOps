"""Versioned, bounded finding evidence for the opt-in assurance analyzers."""
from abc import ABC,abstractmethod
import hashlib
import re
from .production_acceptance import canonical
from .security import redact_data

SCHEMA_VERSION=1
SEVERITIES={"CRITICAL","HIGH","MEDIUM","LOW","INFO"}
KINDS={"ASTNodeRef","TLSHandshakeTrace","HTTPExchangeTrace","CallPathProof","TestRunArtifact","ConfigurationReviewLead","CrossLayerLink","LineageTrace","MigrationDiff","SanitizedTraceArtifact","TestExecutionResult"}
MAX_FINDINGS=1000

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

class VeriOpsAnalyzer(ABC):
    name: str
    version: str
    targets: tuple[str,...]

    @abstractmethod
    def analyze(self,root,revision):
        """Return a bounded revision-bound report; never mutate the checkout."""

    def analyze_checked(self,root,revision,*,allow_legacy_envelope=False):
        """Opt-in strict validation while preserving the existing report bytes."""
        from .assurance_contracts import analyze_checked
        return analyze_checked(self,root,revision,allow_legacy_envelope=allow_legacy_envelope)

def finding(revision,analyzer,version,row,source_sha256,*,kind="ConfigurationReviewLead"):
    if not isinstance(revision,str) or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",revision):
        raise ValueError("Immutable revision required.")
    if kind not in KINDS or row.get("severity") not in SEVERITIES or not re.fullmatch(r"[a-f0-9]{64}",source_sha256):
        raise ValueError("Invalid finding evidence.")
    # These analyzers emit review leads, not autonomous patch permissions.
    location=redact_data({"file":row["file"],"line":row["line"]})
    if not isinstance(location["file"],str) or len(location["file"])>1024 or type(location["line"]) is not int or location["line"]<1:
        raise ValueError("Invalid finding location.")
    detail=redact_data({"rule_id":row["rule_id"],"location":location,"description":row.get("description",row.get("remediation_principle","")),"reachability":row.get("reachability",{"tag":"UNKNOWN","path":[]})})
    evidence={"kind":kind,"probe_id":analyzer+":"+version+":"+row["rule_id"],"source_text_sha256":source_sha256,"observation":detail}
    return {"schema_version":SCHEMA_VERSION,"finding_id":digest({"revision":revision,"analyzer":analyzer,"evidence":evidence}),"revision":revision,"analyzer":analyzer,"analyzer_version":version,"rule_id":row["rule_id"],"severity":row["severity"],"file":location["file"],"line":location["line"],"description":detail["description"],"confidence":"HEURISTIC_UNVERIFIED","status":"DETECTED","automatic_candidate":False,"reachability":detail["reachability"],"evidence":[{**evidence,"artifact_sha256":digest(evidence)}]}

def normalize_report(report,items,analyzer,version,kind):
    hashes={path:hashlib.sha256(source.encode("utf-8")).hexdigest() for path,source in items}
    rows=[];seen=set();size=0;incomplete=bool(report.get("skipped") or report.get("truncated"))
    for row in report["findings"]:
        if row.get("file") not in hashes:
            incomplete=True;continue
        try:result=finding(report["revision"],analyzer,version,row,hashes[row["file"]],kind=kind)
        except (ValueError,KeyError,TypeError):
            incomplete=True;continue
        if result["finding_id"] in seen:continue
        size+=len(canonical(result))
        if len(rows)>=MAX_FINDINGS or size>1024*1024:
            incomplete=True;break
        seen.add(result["finding_id"]);rows.append(result)
    return {**report,"schema_version":SCHEMA_VERSION,"analyzer":analyzer,"analyzer_version":version,"findings":rows,"complete_for_supported_scope":not incomplete,"production_approved":False}


def bind_findings(rows,revision,analyzer,version):
    """Bind specialized findings to the common identity and evidence envelope."""
    bound=[]
    for row in rows:
        clean=redact_data(row)
        artifacts=clean.get("evidence",[])
        if isinstance(artifacts,dict):artifacts=[artifacts]
        evidence=[]
        for item in artifacts:
            body={k:v for k,v in item.items() if k!="artifact_sha256"}
            evidence.append({**body,"artifact_sha256":digest(body)})
        item={**clean,"schema_version":SCHEMA_VERSION,"revision":revision,"analyzer":analyzer,"analyzer_version":version,"evidence":evidence}
        item["finding_id"]=digest({"revision":revision,"analyzer":analyzer,"rule_id":item["rule_id"],"evidence":evidence})
        bound.append(item)
    return bound
