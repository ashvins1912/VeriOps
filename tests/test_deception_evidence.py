import pytest
from veriops.assurance_models import digest
from veriops.runtime_contracts import RuntimeScope
from veriops.deception_evidence import review_events


def fixture():
    scope = RuntimeScope(revision="a"*40, deployment_id="synthetic", service_id="api", tenant_id="qa")
    identity = scope.model_dump(mode="json")
    registration = {"fixture_scope":"synthetic", "scope":identity, "token_sha256":"b"*64,
                    "issued_at":100, "expires_at":200}
    event = {"fixture_scope":"synthetic", "scope":identity, "sequence":1, "observed_at":120,
             "token_sha256":"b"*64, "client_fingerprint_sha256":"c"*64,
             "ip_sha256":"d"*64, "session_sha256":"e"*64}
    return scope, registration, event


def test_known_unknown_expired_and_gap():
    scope, registration, event = fixture()
    report = review_events(scope, [registration], [event], now=150, expected_count=1)
    row = report["observations"][0]
    assert row["verdict"] == "DECEPTION_ACCESS_REVIEW"
    assert row["session_revocation_review"] and row["virtual_patch_review"]
    assert not row["automatic_revocation"] and not row["automatic_patch"]
    assert not report["production_approved"] and not report["sensor_authenticity_verified"]
    assert report["complete_for_supported_scope"]
    assert report["artifact_sha256"] == digest({k:v for k,v in report.items() if k!="artifact_sha256"})
    for change, verdict in [({"token_sha256":"f"*64},"UNKNOWN_TOKEN"),
                            ({"observed_at":200},"OUTSIDE_REGISTRATION_WINDOW"),
                            ({"sequence":2},"DECEPTION_ACCESS_REVIEW")]:
        result = review_events(scope, [registration], [{**event, **change}], now=210, expected_count=1)
        assert result["observations"][0]["verdict"] == verdict
        assert not result["complete_for_supported_scope"]


@pytest.mark.parametrize("change", [{"scope":{}}, {"ip_sha256":"127.0.0.1"},
    {"raw_token":"secret"}, {"fixture_scope":"production"}, {"observed_at":151}, {"sequence":True}])
def test_invalid_metadata_refused(change):
    scope, registration, event = fixture()
    with pytest.raises(ValueError):
        review_events(scope, [registration], [{**event, **change}], now=150, expected_count=1)


def test_duplicate_events_and_registration_refused():
    scope, registration, event = fixture()
    with pytest.raises(ValueError):
        review_events(scope, [registration], [event,event], now=150, expected_count=2)
    with pytest.raises(ValueError):
        review_events(scope, [registration,registration], [event], now=150, expected_count=1)
