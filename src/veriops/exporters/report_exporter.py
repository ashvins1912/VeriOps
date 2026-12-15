"""Structural findings report; no raw source, token values, response bodies or diffs."""
import json
from io import BytesIO
from collections import Counter
from ..projects import inventory,revision
from ..analysis_context import analysis_scope
from ..policy_engine import gate_packs,load_packs
from ..defect_analyzer import defect_audit
from ..migration_guard import migration_audit
from ..aibom import aibom
from ..provenance import manifest
from ..security import redact_data
from ..integration_audit import analyze
from ..supply_chain_guard import supply_chain
from .finding_rows import review_rows
from ..assurance_models import digest

def build_report(root,packs=None,history_metrics=None):
    ref=revision(root)
    with analysis_scope(root,ref) as context:
        report=_build_report(root,packs,history_metrics,ref)
        report["analysis_work"]=dict(context.stats)
        return {**report,"report_sha256":digest(report)}

def _build_report(root,packs,history_metrics,ref):
    packs=gate_packs(packs)
    snap=inventory(root,ref,policy_rules=load_packs(packs))
    ref=snap["revision"];defects=defect_audit(root,ref);migrations=migration_audit(root,ref)
    class SingleRoot:
        def get(self,ident):return {"root":root}
    contracts=analyze(SingleRoot(),["selected"],{"selected":snap})
    supply=supply_chain(root,ref=ref)
    if supply["revision"]!=ref:raise ValueError("Revision changed during report.")
    duplicates=[{"rule_id":"SUP_DUPLICATE","severity":"MEDIUM","file":group[0]["file"],"line":group[0]["line"],"remediation_principle":"Review duplicate function bodies before introducing another implementation."} for group in supply["duplicates"] if group]
    rows,quality=review_rows(ref,(("policy",snap["policy_violations"]),("inventory",snap.get("findings",[])),("defect",defects["findings"]),("migration",migrations["findings"]),("integration",contracts["findings"]),("duplicate_function",duplicates)))
    # AIBOM inventory is independent; refuse mixed revisions.
    bom=aibom(root,ref=ref)
    if next((p["value"] for p in bom["metadata"]["properties"] if p["name"]=="veriops:revision"),None)!=ref:raise ValueError("Revision changed during report.")
    return redact_data({"revision":ref,"schema_version":2,"result_quality":quality,"production_approved":False,"coverage":{"source_files":snap["scanned_files"],"source_skipped":snap.get("skipped_files",0),"policy_skipped":snap.get("policy_skipped_files",0),"defect_skipped":defects["skipped"],"defect_parse_errors":len(defects.get("coverage_details",{}).get("parse_errors",[])),"defect_unsupported_files":len(defects.get("coverage_details",{}).get("unsupported_files",[])),"migration_skipped":migrations["skipped"],"parse_error_count":len(snap.get("parse_errors",[])),"integration_skipped":contracts["coverage"]["selected"]["skipped"],"supply_skipped":supply["skipped"]},"metrics":history_metrics or {"verified_fixes":None,"gate_blocked_candidates":None,"mttvf_seconds":None,"regression_prevention_rate":None},"dependency_review":{"declared":len(supply["dependencies"]),"registry_verified":False,"duplicate_groups":len(supply["duplicates"])},"severity_counts":dict(Counter(x["severity"] for x in rows)),"findings":rows,"aibom":[{"name":x["name"],"type":x["type"]} for x in bom["components"]],"provenance":manifest(root,ref,packs),"limitations":"Static review leads only. Exact repeated observations are collapsed within each analyzer. Same-location observations from different rules remain separate. No runtime or production approval; no raw source or candidate diff."})

def render(report,format):
    if redact_data(report)!=report:raise ValueError("Unredacted export refused.")
    if report.get("report_sha256")!=digest({k:v for k,v in report.items() if k!="report_sha256"}):raise ValueError("Report integrity mismatch.")
    if format=="json":return json.dumps(report,indent=2).encode(),"application/json"
    if format=="md":
        def cell(value):return str(value).replace("|","\\|").replace("\n"," ").replace("\r"," ")
        lines=["# VeriOps engineering findings","",f"Revision: {report['revision']}","","## Executive summary","",report["limitations"],"",*[f"- {k}: {v}" for k,v in report["severity_counts"].items()],"","## Findings and remediation","","| Finding ID | Rule / analyzer | Severity | Location | Evidence and remediation | Verification |","|---|---|---|---|---|---|"]
        for f in report["findings"]:lines.append("| "+" | ".join(cell(v) for v in (f["finding_id"],f["rule_id"]+" / "+f["analyzer"],f["severity"],f"{f['file']}:{f['line']}"+(f":{f['column']}" if f["column"] else "") if f["file"] else "Unavailable",f["description"]+" — "+f["remediation"],f["verification"]))+" |")
        lines+=["","## Coverage and result quality","",*[f"- {k}: {v}" for k,v in {**report["coverage"],**report["result_quality"]}.items()],"","## Provenance","",report["provenance"]["manifest_sha256"],"Report SHA-256: "+report["report_sha256"]]
        return ("\n".join(lines)+"\n").encode(),"text/markdown; charset=utf-8"
    if format!="xlsx":raise ValueError("Unsupported format.")
    from openpyxl import Workbook
    from openpyxl.styles import Font,PatternFill
    from openpyxl.utils import get_column_letter
    wb=Workbook();wb.remove(wb.active)
    def sheet(name,headers,rows,widths):
        ws=wb.create_sheet(name);ws.append(headers)
        for row in rows:
            # Force literal strings: prevent formula injection from filenames or identifiers.
            ws.append([("'" + x) if isinstance(x,str) and x.lstrip().startswith(("=","+","-","@")) else x for x in row])
        for cell in ws[1]:cell.fill=PatternFill("solid",fgColor="17365D");cell.font=Font(color="FFFFFF",bold=True)
        ws.freeze_panes="A2";ws.auto_filter.ref=ws.dimensions
        for i,width in enumerate(widths,1):ws.column_dimensions[get_column_letter(i)].width=width
        return ws
    sheet("Executive Summary",["Metric","Value"],[["Revision",report["revision"]],*report["severity_counts"].items(),["Manifest SHA-256",report["provenance"]["manifest_sha256"]],*report["coverage"].items(),*report["result_quality"].items(),["Report SHA-256",report["report_sha256"]],*report["metrics"].items(),["Scope",report["limitations"]]],[30,95])
    fs=report["findings"]
    ws=sheet("Defects & Findings",["Rule","Severity","File","Line","Column","Finding ID","Analyzer","Description","Remediation","Verification","Evidence SHA-256","Occurrences"],[[f[k] for k in ("rule_id","severity","file","line","column","finding_id","analyzer","description","remediation","verification","evidence_sha256","occurrences")] for f in fs],[24,16,55,12,12,68,24,70,90,90,68,14])
    for row in ws.iter_rows(min_row=2):
        color={"BLOCKER":"F4CCCC","HIGH":"FCE5CD","MEDIUM":"FFF2CC"}.get(row[1].value)
        if color:row[1].fill=PatternFill("solid",fgColor=color)
    sheet("Remediation & Fix Steps",["Step","Finding ID","Rule","Action","Verification"],[[i,f["finding_id"],f["rule_id"],f["remediation"],f["verification"]] for i,f in enumerate(fs,1)],[12,68,24,100,90])
    sheet("Compliance & AIBOM",["Asset","Type"],[[a["name"],a["type"]] for a in report["aibom"]],[55,35])
    out=BytesIO();wb.save(out);return out.getvalue(),"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
