"""Authored synthetic controls only, never an independent holdout claim."""
import json
from hashlib import sha256
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from veriops.frozen_holdout import evaluate
from veriops.production_acceptance import canonical
from veriops.assurance_models import digest

def test_signed_frozen_holdout_and_abstentions(tmp_path):
    cases=[
      {"language":"py","source":"def f(a=[]):\n    return a\n","rule_id":"DEF-005","expected":True},
      {"language":"py","source":"def f(a=None):\n    return a\n","rule_id":"DEF-005","expected":False},
      {"language":"py","source":"def invalid(:\n","rule_id":"DEF-005","expected":True},
      {"language":"sql","source":"SELECT * FROM records WHERE id=1;","rule_id":"DEF-005","expected":False},
    ]
    dataset=tmp_path/"dataset.json";dataset.write_text(json.dumps(cases))
    policy=tmp_path/"policy.json";policy.write_text(json.dumps({"version":2,"dataset_sha256":sha256(dataset.read_bytes()).hexdigest(),
        "languages":["py","sql"],"rule_scopes":[{"language":"py","rule_id":"DEF-005"},{"language":"sql","rule_id":"DEF-005"}],
        "min_positives":1,"min_negatives":1,"min_precision_lower":0.01,"min_recall_lower":0.01,
        "min_coverage":0.5,"max_negative_failure_upper":0.99}))
    private=Ed25519PrivateKey.generate();key=private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    # This fixture tests the review protocol, not independent label provenance.
    statement={"version":1,"reviewer":"synthetic-test-reviewer","detector_revision":"a"*40,"dataset_sha256":sha256(dataset.read_bytes()).hexdigest(),
          "policy_sha256":sha256(policy.read_bytes()).hexdigest(),"label_origin":"independently_supplied"}
    signature=private.sign(b"VeriOps/frozen-holdout/v1\x00"+canonical(statement))
    kwargs={"trusted_key":key,"expected_reviewer":"synthetic-test-reviewer","detector_revision":"a"*40}
    r=evaluate(dataset,policy,statement,signature,**kwargs)
    assert not r["production_approved"] and not r["independence_established_by_veriops"]
    assert not r["metrics"]["passed"]
    py=r["metrics"]["by_rule_language"]["py:DEF-005"]
    assert py["tp"]==1 and py["tn"]==1 and py["positive_abstentions"]==1
    assert py["observed_recall"]==0.5 and py["recall_wilson_lower"]<0.5
    assert r["metrics"]["by_rule_language"]["sql:DEF-005"]["negative_abstentions"]==1
    assert r["artifact_sha256"]==digest({k:v for k,v in r.items() if k!="artifact_sha256"})
    with pytest.raises(ValueError):evaluate(dataset,policy,statement,b"x"*64,**kwargs)
    dataset.write_text(json.dumps(cases)+" ")
    with pytest.raises(ValueError):evaluate(dataset,policy,statement,signature,**kwargs)
