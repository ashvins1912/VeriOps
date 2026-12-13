"""Evidence-derived local metrics, not a compliance or security certification."""
from collections import Counter,defaultdict
from datetime import datetime
from .policy_engine import load_packs,DEFAULT_PACKS,OPTIONAL_PACKS

WEIGHTS={"BLOCKER":20,"HIGH":10,"MEDIUM":3}

def scorecard(projects,runs,detail):
    rules={r["id"]:r["pack"] for r in load_packs([*DEFAULT_PACKS,*OPTIONAL_PACKS])}
    cards=[]
    grouped=defaultdict(list)
    for run in runs:grouped[run.get("project_id")].append(run)
    for project in projects:
        history=grouped[project["id"]]
        latest=next((r for r in history if r["status"]=="scanned"),None)
        snapshot=(detail(latest["id"]) or {}).get("after") if latest else None
        counts=Counter(v["severity"] for v in (snapshot or {}).get("policy_violations",[]))
        stale=bool(snapshot and project.get("current_revision") and snapshot.get("revision")!=project["current_revision"])
        coverage=bool(snapshot is not None and "policy_violations" in snapshot and not snapshot.get("skipped_files") and not snapshot.get("policy_skipped_files") and not snapshot.get("parse_errors") and not stale)
        packs={}
        for pack in sorted(set(rules.values())):
            items=[v for v in (snapshot or {}).get("policy_violations",[]) if rules.get(v["rule_id"])==pack]
            packs[pack]=dict(Counter(v["severity"] for v in items)) if snapshot is not None and pack in snapshot.get("policy_packs",("hipaa_phi","tenant_isolation","change_guardrails")) else None
        cards.append({"project_id":project["id"],"revision":(snapshot or {}).get("revision"),"score":max(0,100-sum(WEIGHTS.get(k,0)*v for k,v in counts.items())) if coverage else None,"counts":dict(counts),"packs":packs,"coverage_complete":coverage,"stale":stale,"latest_scan_at":latest.get("finished_at") if latest else None})
    verified=[];blocked=0;durations=[]
    for run in runs:
        if run.get("status")=="verified" and run.get("patch_sha256"):
            evidence=detail(run["id"]) or {}
            if evidence.get("status")!="verified" or not evidence.get("patch"):
                continue
            verified.append(run)
            try:
                seconds=(datetime.fromisoformat(run["finished_at"])-datetime.fromisoformat(run["created_at"])).total_seconds()
                if seconds>=0:
                    durations.append(seconds)
            except (KeyError,ValueError,TypeError):
                pass
        elif run.get("status")=="blocked" and run.get("gate_blocked"):
            blocked+=1
    scored=[c["score"] for c in cards if c["score"] is not None]
    return {"projects":cards,"workspace_score":round(sum(scored)/len(scored),1) if scored else None,"scored_projects":len(scored),"verified_fixes":len(verified),"gate_blocked_candidates":blocked,"regression_prevention_rate":blocked/(blocked+len(verified)) if blocked+len(verified) else None,"mttvf_seconds":round(sum(durations)/len(durations),2) if durations else None,"duration_samples":len(durations),"roi_time_saved_seconds":None,"methodology":"Score = max(0,100−20×BLOCKER−10×HIGH−3×MEDIUM) for latest complete scan; workspace mean of scored projects. MTTVF measures verification run elapsed time only. Rate is blocked gate outcomes divided by verified plus gate-blocked outcomes; not measured prevented incidents. No scan, stale revision or incomplete scan = unknown. Time saved is not measured without a comparison baseline."}
