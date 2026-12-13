from veriops.security import redact_data,redact_secrets

def test_redact_database_jwt_and_labeled_sensitive_text(monkeypatch):
    fake_db="postgresql://synthetic:fixture-password@localhost/test"
    fake_jwt="eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlIn0."+"A"*40
    monkeypatch.setenv("VERIOPS_GITHUB_WEBHOOK_SECRET","fixture-webhook-secret")
    raw=f"{fake_db} {fake_jwt} ssn=123-45-6789 Aadhaar: 1234 5678 9012 fixture-webhook-secret"
    result=redact_secrets(raw)
    for fragment in ("fixture-password",fake_jwt,"123-45-6789","1234 5678 9012","fixture-webhook-secret"):
        assert fragment not in result

def test_normalized_sensitive_fields_preserve_ordinary_metadata():
    result=redact_data({"patientId":"fictional","medical-record-number":"fictional","databaseUrl":"fictional","apiKey":"fictional","status":"scanned","count":1})
    assert all(result[k]=="[REDACTED]" for k in ("patientId","medical-record-number","databaseUrl","apiKey"))
    assert result["status"]=="scanned" and result["count"]==1
