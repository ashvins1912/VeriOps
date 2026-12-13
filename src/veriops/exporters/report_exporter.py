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

def build_report(root,packs=None,history_metrics=None):
    ref=revision(root)
    with analysis_scope(root,ref) as context:
        report=_build_report(root,packs,history_metrics,ref)
        report["analysis_work"]=dict(context.stats)
        return report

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
    rows=[]
    for group in (snap["policy_violations"],snap.get("findings",[]),defects["findings"],migrations["findings"],contracts["findings"],duplicates):
        for item in group:
            rows.append({"rule_id":item.get("rule_id",item.get("rule","REVIEW")),"severity":item.get("severity","MEDIUM"),"file":item.get("file",""),"line":item.get("line",1),"remediation":item.get("remediation_principle", "Review the indicated static lead and reproduce before changing source."),"taint_locations":[{"file":step["file"],"line":step["line"]} for step in item.get("taint_chain",[])]})
    # AIBOM inventory is independent; refuse mixed revisions.
    bom=aibom(root,ref=ref)
    if next((p["value"] for p in bom["metadata"]["properties"] if p["name"]=="veriops:revision"),None)!=ref:raise ValueError("Revision changed during report.")
    return redact_data({"revision":ref,"coverage":{"source_files":snap["scanned_files"],"source_skipped":snap.get("skipped_files",0),"policy_skipped":snap.get("policy_skipped_files",0),"defect_skipped":defects["skipped"],"migration_skipped":migrations["skipped"],"parse_error_count":len(snap.get("parse_errors",[])),"integration_skipped":contracts["coverage"]["selected"]["skipped"],"supply_skipped":supply["skipped"]},"metrics":history_metrics or {"verified_fixes":None,"gate_blocked_candidates":None,"mttvf_seconds":None,"regression_prevention_rate":None},"dependency_review":{"declared":len(supply["dependencies"]),"registry_verified":False,"duplicate_groups":len(supply["duplicates"])},"severity_counts":dict(Counter(x["severity"] for x in rows)),"findings":rows,"aibom":[{"name":x["name"],"type":x["type"]} for x in bom["components"]],"provenance":manifest(root,ref,packs),"limitations":"Static review leads only. No raw source or candidate diff is included; use existing verified patch evidence separately."})

def render(report,format):
    report=redact_data(report)
    if format=="json":return json.dumps(report,indent=2).encode(),"application/json"
    if format=="md":
        def cell(value):return str(value).replace("|","\\|").replace("\n"," ").replace("\r"," ")
        lines=["# VeriOps engineering findings","",f"Revision: {report['revision']}","","## Executive summary","",report["limitations"],"",*[f"- {k}: {v}" for k,v in report["severity_counts"].items()],"","## Findings and remediation","","| Rule | Severity | Location | Fix step |","|---|---|---|---|"]
        for f in report["findings"]:lines.append("| "+" | ".join(cell(v) for v in (f["rule_id"],f["severity"],f"{f['file']}:{f['line']}",f["remediation"]))+" |")
        lines+=["","## Provenance","",report["provenance"]["manifest_sha256"]]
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
    sheet("Executive Summary",["Metric","Value"],[["Revision",report["revision"]],*report["severity_counts"].items(),["Manifest SHA-256",report["provenance"]["manifest_sha256"]],*report["coverage"].items(),*report["metrics"].items(),["Scope",report["limitations"]]],[30,95])
    fs=report["findings"]
    ws=sheet("Defects & Findings",["Rule","Severity","File","Line","Remediation"],[[f[k] for k in ("rule_id","severity","file","line","remediation")] for f in fs],[24,16,55,12,90])
    for row in ws.iter_rows(min_row=2):
        color={"BLOCKER":"F4CCCC","HIGH":"FCE5CD","MEDIUM":"FFF2CC"}.get(row[1].value)
        if color:row[1].fill=PatternFill("solid",fgColor=color)
    sheet("Remediation & Fix Steps",["Step","Rule","Action"],[[i,f["rule_id"],f["remediation"]] for i,f in enumerate(fs,1)],[12,24,100])
    sheet("Compliance & AIBOM",["Asset","Type"],[[a["name"],a["type"]] for a in report["aibom"]],[55,35])
    out=BytesIO();wb.save(out);return out.getvalue(),"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
