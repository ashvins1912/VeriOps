import re
import pytest
from veriops.taint import trace_cross_module_phi
from veriops.policy_engine import evaluate,load_packs

BASE=[("src/service.py","from logger_helper import record as send\ndef route(patient_id):\n    value=patient_id\n    send(value)\n"),
      ("src/logger_helper.py","def record(value):\n    logger.info(value)\n")]

def scan(items):
    return trace_cross_module_phi(items,re.compile(r"^patient_id$"),{"info"})

def test_cross_module_direct_call_and_policy_integration():
    report=scan(BASE)
    assert report["complete_for_supported_scope"]
    assert len(report["findings"])==1
    row=report["findings"][0]
    assert row["file"]=="src/logger_helper.py" and row["line"]==2
    assert [(n["file"],n["line"]) for n in row["taint_chain"]]==[("src/service.py",2),("src/service.py",4),("src/logger_helper.py",2)]
    hits=evaluate(BASE,[rule for rule in load_packs("hipaa_phi") if rule["id"]=="PHI_LOG"])
    assert len(hits)==1 and hits[0]["file"]=="src/logger_helper.py" and hits[0]["taint_chain"]==row["taint_chain"]

@pytest.mark.parametrize("caller",[
    "from logger_helper import record as send\ndef route(patient_id,send):\n    send(patient_id)\n",
    "from logger_helper import record as send\nsend=other\ndef route(patient_id):\n    send(patient_id)\n",
    "from logger_helper import record as send\ndef route(patient_id):\n    send(*patient_id)\n",
    "from logger_helper import record as send\ndef route(patient_id):\n    send(value=patient_id, **other)\n",
    "from logger_helper import record as send\ndef route(patient_id):\n    send(patient_id,value=patient_id)\n",
    "from logger_helper import record as send\ndef route(patient_id):\n    value=patient_id\n    value='safe'\n    send(value)\n",
    "from logger_helper import record as send\ndef route(patient_id):\n    if enabled:\n        send(patient_id)\n",
    "from logger_helper import record as send\nfrom external import *\ndef route(patient_id):\n    send(patient_id)\n",
])
def test_cross_module_ambiguous_or_overwritten_calls_abstain(caller):
    assert scan([("src/service.py",caller),BASE[1]])["findings"]==[]

def test_duplicate_module_and_decorated_callee_abstain():
    assert scan(BASE+[("logger_helper.py",BASE[1][1])])["findings"]==[]
    assert scan([BASE[0],("src/logger_helper.py","@replace\ndef record(value):\n    logger.info(value)\n")])["findings"]==[]
    assert not scan(BASE+[BASE[1]])["complete_for_supported_scope"]

def test_bounded_cross_module_scan():
    report=scan(BASE+[(f"src/extra{i}.py","x=1") for i in range(129)])
    assert not report["complete_for_supported_scope"] and not report["findings"]
