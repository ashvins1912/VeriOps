import pytest
from test_production_acceptance import fixture, REV, IMAGE
from veriops.signed_release_review import assess
from veriops.production_acceptance import canonical
import hashlib
import json


def test_strict_review_rejects_legacy_policy(tmp_path):
    bundle, _, _, _, _, path, checksum = fixture(tmp_path)
    with pytest.raises(ValueError):
        assess(bundle, path, policy_sha256=checksum, revision=REV,
               image_sha256=IMAGE, environment="synthetic")


def test_strict_review_reports_missing_evidence_without_authorizing_release(tmp_path):
    bundle, _, _, _, _, path, _ = fixture(tmp_path)
    policy = json.loads(path.read_bytes())
    policy.update(version=4, operational_limits={
        "min_requests":100, "max_p95_ms":200, "max_error_rate":.01,
        "min_failover_trials":2, "max_rto_seconds":60, "max_rpo_seconds":10, "min_alert_trials":2},
        frozen_holdouts={gate:{"dataset_sha256":"c"*64,"policy_sha256":"d"*64}
                         for gate in ("candidate_holdout","detector_holdout")})
    raw = canonical(policy)
    path.write_bytes(raw)
    result = assess(bundle, path, policy_sha256=hashlib.sha256(raw).hexdigest(),
                    revision=REV, image_sha256=IMAGE, environment="synthetic")
    assert result["review_policy_version"] == 4
    assert not result["signed_review_evidence_accepted"]
    assert not result["release_execution_authorized"]
    assert "candidate_holdout" in result["unresolved_gates"]
    assert "exact_ci" in result["unresolved_gates"]
