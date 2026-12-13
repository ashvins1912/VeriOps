from veriops.discovery import scan

def test_tenant_scope_is_not_specific_to_a_sample_domain(tmp_path):
    source = '''
def load_patient(principal, patient_id):
    return db.execute("SELECT name FROM patients WHERE patient_id = ?", (patient_id,))
'''
    result=scan(tmp_path,[("src/health.py",source)])
    assert any(f["rule"]=="TENANT_SCOPE" for f in result["findings"])

def test_sensitive_alias_reaches_log(tmp_path):
    source = '''
def callback(access_token):
    copied = access_token
    wrapped = {"token": copied}
    logger.info(wrapped)
'''
    result=scan(tmp_path,[("src/callback.py",source)])
    assert any(f["rule"]=="LOG_SENSITIVE" for f in result["findings"])
    assert "access_token" in result["sensitive_flow_candidates"][0]["ingress_names"]

def test_generic_event_ledger_recognition(tmp_path):
    source = '''
@consumer("patient.updated")
def handle(event_id):
    db.execute("INSERT INTO event_inbox (event_id) VALUES (?) ON CONFLICT(event_id) DO NOTHING", (event_id,))
    db.execute("UPDATE patients SET state = 'reviewed'")
'''
    result=scan(tmp_path,[("src/consumer.py",source)])
    assert not any(f["rule"]=="IDEMPOTENCY" for f in result["findings"])
