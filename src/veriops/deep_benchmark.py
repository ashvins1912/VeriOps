"""Digest-pinned operator-supplied DeepSystemAnalyzer fixture evaluation.

Not an independent-label attestation. Never executes fixture source or fetches
remote repositories. Absence in an unsupported/ambiguous case is abstention.
"""
import hashlib
import re
from collections import defaultdict
from .deep_system import build_snapshot,analyze,digest
from .deep_ingest import checked_path,language
from .production_acceptance import _read,_decode
from .holdout_acceptance import lower_bound

HTTP_RULES={"DSA_REQUIRED_PARAMETER","DSA_REQUIRED_BODY","DSA_REQUIRED_FIELD","DSA_FIELD_TYPE","DSA_FIELD_LENGTH","DSA_EXTRA_FIELD"}
DECLARED_RULES={"DSA_SERVICE_REQUIRED","DSA_SERVICE_TYPE"}
PY_RULES={"DSA_LITERAL_ZERO_DIVISOR","DSA_EMPTY_SEQUENCE_INDEX","DSA_SWALLOWED_EXCEPTION"}
CSS_RULES={"DSA_CSS_FIXED_WIDTH","DSA_CSS_VIEWPORT_HEIGHT"}
from .sql_defects import RULES as SQL_RULES
RULES=HTTP_RULES|DECLARED_RULES|PY_RULES|CSS_RULES|set(SQL_RULES)
HTTP_LANGUAGES={"python","javascript","typescript","tsx"}
REQUIRED_SCOPES={f"{r}/{lang}" for r in HTTP_RULES for lang in HTTP_LANGUAGES}|{f"{r}/manifest" for r in DECLARED_RULES}|{f"{r}/python" for r in PY_RULES}|{f"{r}/css" for r in CSS_RULES}|{f"{r}/sql" for r in SQL_RULES}

def fixture_language(rule,graphs):
    if rule in SQL_RULES:return "sql" if all(language(p)=="sql" for g in graphs for p in g["files"]) else "unresolved"
    if rule in DECLARED_RULES:return "manifest"
    if rule in PY_RULES:return "python" if all(language(p)=="python" for g in graphs for p in g["files"]) else "unresolved"
    if rule in CSS_RULES:return "css" if all(language(p)=="css" for g in graphs for p in g["files"]) else "unresolved"
    candidates={language(c["location"]["file"]) for g in graphs for c in g["http_calls"]}
    if not candidates:candidates={language(p) for g in graphs for p in g["files"]}&HTTP_LANGUAGES
    return next(iter(candidates)) if len(candidates)==1 and candidates<=HTTP_LANGUAGES else "unresolved"


def metrics(rows):
    tp=sum(r["expected"] and r["detected"] is True for r in rows)
    fp=sum(not r["expected"] and r["detected"] is True for r in rows)
    fn=sum(r["expected"] and r["detected"] is False for r in rows)
    tn=sum(not r["expected"] and r["detected"] is False for r in rows)
    pa=sum(r["expected"] and r["detected"] is None for r in rows)
    na=sum(not r["expected"] and r["detected"] is None for r in rows)
    pos=tp+fn+pa;neg=tn+fp+na
    recall=lower_bound(tp,pos) if pos else None
    # Count negative abstentions as failures for the acceptance bound.
    upper=1-lower_bound(tn,neg) if neg else None
    coverage=(tp+fp+fn+tn)/len(rows) if rows else 0
    return {"cases":len(rows),"tp":tp,"fp":fp,"fn":fn,"tn":tn,
            "positive_abstentions":pa,"negative_abstentions":na,"coverage":coverage,
            "precision":tp/(tp+fp) if tp+fp else None,"recall":tp/pos if pos else None,
            "false_positive_rate":fp/(fp+tn) if fp+tn else None,
            "recall_wilson_lower":recall,"conservative_negative_failure_wilson_upper":upper,
            "thresholds_met":bool(pos>=100 and neg>=100 and recall is not None and recall>=.95 and upper is not None and upper<=.05 and coverage>=.99)}

def evaluated_absence(rule,graphs,report):
    if any(g["skipped_sources"] or g["omitted_graph_records"] for g in graphs):return False
    if rule in HTTP_RULES:
        # Restrict absence to a uniquely matched literal call with no unknown
        # constraints or dynamic options. Other unsupported calls abstain.
        checks=report["integration_checks"]
        return len(checks)==1 and checks[0].get("status") in {"CHECKED_LITERAL_SUBSET","REVIEW_LEADS"} and checks[0].get("unsupported_constraints") is False and sum(len(g["http_calls"]) for g in graphs)==1
    if rule in DECLARED_RULES:
        checks=report["integration_checks"]
        return len(checks)==1 and checks[0].get("status") in {"CHECKED_DECLARATION_SUBSET","REVIEW_LEADS"} and sum(len(g.get("service_contracts",[])) for g in graphs)==2
    if len(graphs)!=1:return False
    g=graphs[0]
    files=g["files"]
    wanted=".sql" if rule in SQL_RULES else ".py" if rule in PY_RULES else ".css"
    if len(files)!=1 or not next(iter(files)).endswith(wanted):return False
    if rule in SQL_RULES:return not any(x["layer"]=="sql_defects" for x in g["coverage"])
    if any(x["layer"]=="parser" for x in g["coverage"]):return False
    return True

def evaluate(path,expected_sha):
    if type(expected_sha) is not str or not re.fullmatch(r"[a-f0-9]{64}",expected_sha):raise ValueError("Frozen dataset SHA-256 required.")
    raw=_read(path,64*1024*1024)
    if hashlib.sha256(raw).hexdigest()!=expected_sha:raise ValueError("Dataset digest mismatch.")
    cases=_decode(raw)
    if type(cases) is not list or not 1<=len(cases)<=10000:raise ValueError("Bounded dataset required.")
    seen=set();ids=set();out=[]
    for case in cases:
        if type(case) is not dict or set(case)!={"id","rule","expected","projects"}:raise ValueError("Invalid case.")
        ident,rule,expected,projects=(case[k] for k in ("id","rule","expected","projects"))
        if type(ident) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}",ident) or ident in ids or type(rule) is not str or rule not in RULES or type(expected) is not bool or type(projects) is not dict or not 1<=len(projects)<=4:raise ValueError("Invalid fixture identity or unsupported rule.")
        ids.add(ident)
        graphs=[];content_groups=[];key=digest({"rule":rule,"projects":projects})
        for project,files in sorted(projects.items()):
            if type(files) is not dict or not 1<=len(files)<=12:raise ValueError("Bounded source files required.")
            items=[]
            for name,source in sorted(files.items()):
                checked_path(name)
                if not language(name) or type(source) is not str or len(source.encode("utf-8"))>32768:raise ValueError("Unsupported fixture source.")
                items.append((name,source))
            content_groups.append(digest(sorted((language(name),hashlib.sha256(source.encode("utf-8")).hexdigest()) for name,source in items)))
            graphs.append(build_snapshot(project,items,0,"directory"))
        content_key=digest({"rule":rule,"projects":sorted(content_groups)})
        if content_key in seen:raise ValueError("Duplicate or contradictory fixture, including renamed project/file copies.")
        seen.add(content_key)
        report=analyze(graphs)
        hit=any(f["rule_id"]==rule for f in report["findings"])
        lang=fixture_language(rule,graphs)
        observed=None if lang=="unresolved" else True if hit else False if evaluated_absence(rule,graphs,report) else None
        out.append({"id":ident,"rule":rule,"language":lang,"expected":expected,"detected":observed,"fixture_sha256":key,"content_sha256":content_key})
    groups=defaultdict(list)
    for row in out:groups[row["rule"]].append(row)
    by_rule={k:metrics(v) for k,v in sorted(groups.items())}
    scopes=defaultdict(list)
    for row in out:scopes[row["rule"]+"/"+row["language"]].append(row)
    by_rule_language={k:metrics(v) for k,v in sorted(scopes.items())}
    return {"dataset_sha256":expected_sha,"dataset_cases":len(out),"by_rule":by_rule,"overall":metrics(out),"outcomes":out,
            "all_supported_rules_present":set(groups)==RULES,"by_rule_language":by_rule_language,
            "required_rule_language_scopes":sorted(REQUIRED_SCOPES),"missing_rule_language_scopes":sorted(REQUIRED_SCOPES-set(scopes)),
            "observed_thresholds_met":set(scopes)==REQUIRED_SCOPES and all(v["thresholds_met"] for v in by_rule_language.values()),
            "independent_labels_verified":False,"production_approved":False,
            "scope":"Operator-supplied frozen fixtures for explicitly supported rules, not general or independently certified production accuracy."}
