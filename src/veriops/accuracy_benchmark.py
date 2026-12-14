"""Small, explicit synthetic accuracy baseline, not real-world validation.

Measure rule presence per labeled case; never execute fixture code.
"""
import hashlib
import json
from .defect_analyzer import analyze_sources
from .policy_engine import evaluate,load_packs
from .security import redact_data

CASES=(
    ("mutable_default","src/a.py","def f(items=[]):\n    items.append(7)\n    return items\n","DEF-005",True),
    ("fresh_default","src/a.py","def f(items=None):\n    if items is None:\n        items=[]\n    return items\n","DEF-005",False),
    ("missing_await","src/a.py","async def f():\n    return 1\nasync def g():\n    f()\n","DEF-001",True),
    ("awaited","src/a.py","async def f():\n    return 1\nasync def g():\n    await f()\n","DEF-001",False),
    ("discarded_file","src/a.py","open('file.txt')\n","DEF-003",True),
    ("managed_file","src/a.py","with open('file.txt') as f:\n    f.read()\n","DEF-003",False),
    ("null_deref","src/a.py","value=None.foo\n","DEF-002",True),
    ("nonnull","src/a.py","value='x'.upper()\n","DEF-002",False),
    ("loop_query","src/a.py","for item in items:\n    db.execute(item)\n","DEF-004",True),
    ("batch_query","src/a.py","db.executemany(query,items)\n","DEF-004",False),
    ("phi_python","src/a.py","def f(patient_id):\n    logger.info(patient_id)\n","PHI_LOG",True),
    ("phi_masked","src/a.py","def f(patient_id):\n    logger.info(mask(patient_id))\n","PHI_LOG",False),
    ("phi_ts","src/a.ts","console.log(patient_id);\n","PHI_LOG",True),
    ("phi_literal","src/a.ts",'console.log("patient_id");\n',"PHI_LOG",False),
    ("tenant_unscoped","src/a.sql","SELECT * FROM records WHERE id = 1;\n","TENANT_QUERY",True),
    ("tenant_scoped","src/a.sql","SELECT * FROM records WHERE org_id = 1;\n","TENANT_QUERY",False),
    ("legacy_crypto","src/a.py","hashlib.md5(b'x')\n","CRYPTO_LEGACY",True),
    ("modern_hash","src/a.py","hashlib.sha256(b'x')\n","CRYPTO_LEGACY",False),
)
PACKS="hipaa_phi,tenant_isolation,pqc_and_zero_trust"

def summarize(outcomes):
    tp=sum(x["expected"] and x["detected"] for x in outcomes)
    fp=sum(not x["expected"] and x["detected"] for x in outcomes)
    fn=sum(x["expected"] and not x["detected"] for x in outcomes)
    tn=sum(not x["expected"] and not x["detected"] for x in outcomes)
    ratio=lambda a,b: a/b if b else None
    return {"tp":tp,"fp":fp,"fn":fn,"tn":tn,"precision":ratio(tp,tp+fp),"recall":ratio(tp,tp+fn),"f1":ratio(2*tp,2*tp+fp+fn)}

def benchmark():
    rules=load_packs(PACKS)
    outcomes=[]
    for name,path,source,rule,expected in CASES:
        hits=analyze_sources([(path,source)]) if rule.startswith("DEF-") else evaluate([(path,source)],rules)
        outcomes.append({"case_id":name,"rule_id":rule,"expected":expected,"detected":any(h["rule_id"]==rule for h in hits)})
    return redact_data({"dataset":"synthetic-smoke-v1","dataset_sha256":hashlib.sha256(json.dumps(CASES,separators=(",",":")).encode()).hexdigest(),"policy_sha256":hashlib.sha256(json.dumps(rules,sort_keys=True,separators=(",",":")).encode()).hexdigest(),"cases":len(CASES),"metrics":summarize(outcomes),"by_rule":{rule:summarize([o for o in outcomes if o["rule_id"]==rule]) for rule in sorted({c[3] for c in CASES})},"outcomes":outcomes,"scope":"Authored positive/negative smoke cases, target rule presence only. No held-out corpus, real repository accuracy, or patch correctness estimate."})


def external_benchmark(path):
    """Evaluate a locally supplied labeled corpus without executing or exporting its source."""
    from pathlib import Path
    import ast,re
    with Path(path).open("rb") as stream:raw=stream.read(4*1024*1024+1)
    if len(raw)>4*1024*1024:raise ValueError("Dataset exceeds budget.")
    from .production_acceptance import _decode
    cases=_decode(raw)
    if not isinstance(cases,list) or not 1<=len(cases)<=500:raise ValueError("Dataset must contain 1–500 cases.")
    rules=load_packs(PACKS);kinds={r["id"]:r["kind"] for r in rules};supported=set(kinds)|{f"DEF-{i:03d}" for i in range(1,6)}
    outcomes=[];seen=set()
    for row in cases:
        if not isinstance(row,dict) or set(row)!={"language","source","rule_id","expected"}:raise ValueError("Invalid benchmark case.")
        language,source,rule,expected=(row[k] for k in ("language","source","rule_id","expected"))
        if language not in {"py","js","ts","java","sql"} or not isinstance(source,str) or len(source.encode())>65536 or not isinstance(rule,str) or rule not in supported or type(expected) is not bool:raise ValueError("Unsupported case or rule.")
        key=hashlib.sha256(json.dumps([language,source,rule],separators=(",",":")).encode()).hexdigest()
        if key in seen:raise ValueError("Duplicate or contradictory benchmark case.")
        seen.add(key)
        case={"case_id":key,"language":language,"rule_id":rule,"expected":expected}
        # The fixed corpus path has no frontend context; SQL has no logger,
        # HTTP route or application crypto call surface in the selected rules.
        applicable=(language=="py" or (language in {"js","ts","java"} and rule in {"DEF-001","DEF-002"})) if rule.startswith("DEF-") else (
            kinds[rule] in {"phi_sink","tenant_route","tenant_query","crypto_review"} and (language!="sql" or kinds[rule]=="tenant_query"))
        if not applicable:
            outcomes.append({**case,"detected":None,"status":"abstained","reason":"unsupported_rule_language"})
            continue
        try:
            if not source.strip():raise ValueError("Empty source.")
            if language=="py":ast.parse(source)
            hits=analyze_sources([("src/fixture."+language,source)]) if rule.startswith("DEF-") else evaluate([("src/fixture."+language,source)],[r for r in rules if r["id"]==rule])
            outcomes.append({**case,"detected":any(x["rule_id"]==rule for x in hits),"status":"evaluated"})
        except (SyntaxError,ValueError,RecursionError):
            outcomes.append({**case,"detected":None,"status":"abstained","reason":"invalid_or_unavailable_source"})
    evaluated=[o for o in outcomes if o["status"]=="evaluated"]
    languages=sorted({o["language"] for o in outcomes})
    return {"dataset":"operator_supplied","dataset_sha256":hashlib.sha256(raw).hexdigest(),"cases":len(cases),"evaluated":len(evaluated),"abstained":len(cases)-len(evaluated),"metrics":summarize(evaluated),"by_language":{language:{"cases":sum(o["language"]==language for o in outcomes),"evaluated":sum(o["language"]==language for o in evaluated),"metrics":summarize([o for o in evaluated if o["language"]==language])} for language in languages},"by_rule":{rule:summarize([o for o in evaluated if o["rule_id"]==rule]) for rule in sorted({o["rule_id"] for o in outcomes})},"outcomes":outcomes,"scope":"Target-rule presence on operator labels, source not exported. Unsupported rule/language combinations and empty or invalid Python inputs abstain. Non-Python lexical analysis does not establish syntax validity. Independence, correctness and representativeness of labels are not established by VeriOps; abstentions excluded from confusion matrix and reported separately."}
