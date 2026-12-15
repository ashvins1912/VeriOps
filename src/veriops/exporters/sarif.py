"""SARIF 2.1.0 export of actual static review leads, not confirmed vulnerabilities."""
import hashlib
from pathlib import PurePosixPath
from urllib.parse import quote
from ..security import redact_secrets,redact_data
from ..assurance_models import digest

SCHEMA="https://json.schemastore.org/sarif-2.1.0.json"
LEVEL={"BLOCKER":"error","HIGH":"error","MEDIUM":"warning"}

def location(file,line,column=None):
    if not isinstance(file,str) or not file or "\\" in file or PurePosixPath(file).is_absolute() or any(p in {"",".",".."} for p in file.split("/")):
        raise ValueError("Invalid SARIF source path.")
    if type(line) is not int or line<1:
        raise ValueError("Invalid SARIF source line.")
    region={"startLine":line}
    if type(column) is int and column>=1:region["startColumn"]=column
    return {"physicalLocation":{"artifactLocation":{"uri":quote(file,safe="/"),"uriBaseId":"%SRCROOT%"},"region":region}}

def export_sarif(inventory):
    rules={};results=[];seen=set();duplicates=0
    def add(item,policy=False):
        nonlocal duplicates
        identity=digest({"policy":policy,"row":redact_data(item)})
        if identity in seen:
            duplicates+=1;return
        seen.add(identity)
        ident=item.get("rule_id") if policy else item.get("rule")
        message=item.get("remediation_principle") if policy else item.get("summary")
        if not isinstance(ident,str) or not isinstance(message,str):
            return
        severity=item.get("severity","MEDIUM") if policy else "MEDIUM"
        level=LEVEL.get(severity,"warning")
        rules.setdefault(ident,{"id":ident,"shortDescription":{"text":ident},"defaultConfiguration":{"level":level}})
        loc=location(item["file"],item["line"],item.get("column"))
        fingerprint=item.get("fingerprint") or hashlib.sha256(f"{ident}:{item['file']}:{item['line']}".encode()).hexdigest()
        result={"ruleId":ident,"level":level,"message":{"text":redact_secrets(message)},"locations":[loc],"partialFingerprints":{"veriops/v1":fingerprint,"veriops/evidence-v1":identity},"properties":{"severity":severity,"reviewLead":True,"evidenceSha256":identity}}
        # Only explicitly supplied, ordered, source-located chains are represented.
        chain=item.get("taint_chain")
        if isinstance(chain,list) and len(chain)>1:
            flow=[{"location":{**location(step["file"],step["line"]),"message":{"text":redact_secrets(step.get("message","Flow location"))}}} for step in chain]
            result["codeFlows"]=[{"threadFlows":[{"locations":flow}]}]
        results.append(result)
    for item in inventory.get("findings",[]):
        add(item)
    for item in inventory.get("policy_violations",[]):
        add(item,True)
    return {"$schema":SCHEMA,"version":"2.1.0","runs":[{"tool":{"driver":{"name":"VeriOps","informationUri":"https://github.com/ashvins1912/VeriOps","rules":list(rules.values())}},"originalUriBaseIds":{"%SRCROOT%":{"uri":"file:///","description":{"text":"Repository-relative source paths"}}},"results":results,"properties":{"revision":inventory.get("revision") or "unknown","coverage":inventory.get("coverage") or "Static review leads","duplicateObservationsRemoved":duplicates}}]}
