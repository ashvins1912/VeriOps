from veriops.policy_engine import evaluate, load_packs

def test_phi_alias_and_redaction():
    source = "def handler(ssn):\n    value = ssn\n    logger.info(value)\n    logger.info(mask(ssn))\n"
    hits = evaluate([("src/api.py", source)], load_packs("hipaa_phi"))
    assert [v["line"] for v in hits if v["rule_id"]=="PHI_LOG"] == [3]
    assert all("evidence_snippet" in v for v in hits)

def test_tenant_and_architecture():
    hits = evaluate([("src/db.py", "def get(principal):\n    db.execute('SELECT * FROM patients WHERE id = ?', (1,))\n"), ("frontend/src/app.ts", "import db from '../../backend/db';\nconsole.log(patient_id);\n")], load_packs())
    assert {"TENANT_QUERY","ARCH_FRONTEND_IMPORT","PHI_LOG"} <= {v["rule_id"] for v in hits}

def test_no_literal_secret_in_evidence():
    hits=evaluate([("frontend/src/app.js", 'const api_key = "VERY-PRIVATE-VALUE";')],load_packs())
    assert any(v["rule_id"]=="ARCH_SECRET" for v in hits)
    assert "VERY-PRIVATE-VALUE" not in str(hits)
