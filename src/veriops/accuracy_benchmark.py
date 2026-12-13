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
