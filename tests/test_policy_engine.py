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

def test_multilanguage_policy_coverage():
    hits=evaluate([
        ("src/api.ts","const copied = mrn;\nconsole.log(copied);\nconsole.log(mask(mrn));\n"),
        ("src/Patient.java","logger.info(diagnosis);\n"),
        ("src/query.sql","SELECT * FROM records WHERE id = 1;\nSELECT * FROM records WHERE org_id = 1;\n"),
        ("src/api.py","def save(dob):\n    store.write(dob)\n    raise ValueError(dob)\n"),
    ],load_packs())
    assert {(x["file"],x["rule_id"]) for x in hits}>={("src/api.ts","PHI_LOG"),("src/Patient.java","PHI_LOG"),("src/query.sql","TENANT_QUERY"),("src/api.py","PHI_STORAGE"),("src/api.py","PHI_ERROR")}
    assert [x["line"] for x in hits if x["file"]=="src/api.ts" and x["rule_id"]=="PHI_LOG"]==[2]
    assert [x["line"] for x in hits if x["file"]=="src/query.sql" and x["rule_id"]=="TENANT_QUERY"]==[1]

def test_pack_files_match_packaged_runtime():
    from pathlib import Path
    root=Path(__file__).resolve().parents[1]
    for path in (root/"policies").glob("*.yaml"):
        assert path.read_bytes()==(root/"src/veriops/policies"/path.name).read_bytes()

def test_scope_comment_and_order_by_are_not_authorization():
    hits=evaluate([("src/query.sql","SELECT * FROM patients WHERE id = 1 -- tenant_id = 2\nSELECT * FROM patients WHERE id = 1 ORDER BY tenant_id;\nSELECT 1;\nSELECT * FROM patients WHERE tenant_id = 2;\n")],load_packs("tenant_isolation"))
    assert [x["line"] for x in hits if x["rule_id"]=="TENANT_QUERY"]==[1,2]

def test_js_literal_comments_and_multiline_calls():
    src='// console.log(ssn)\nconsole.log("patient_id");\nconsole.log(\n    patient_id\n);\nconsole.log(data["mrn"]);\n'
    hits=evaluate([("src/api.ts",src)],load_packs("hipaa_phi"))
    assert [x["line"] for x in hits if x["rule_id"]=="PHI_LOG"]==[3,6]

def test_raw_database_write_is_phi_storage_lead():
    src="def save(patient_id):\n    db.execute('INSERT INTO records VALUES (?)', (patient_id,))\n    db.execute('SELECT * FROM records WHERE patient_id = ?', (patient_id,))\n"
    hits=evaluate([("src/api.py",src)],load_packs("hipaa_phi"))
    assert [x["line"] for x in hits if x["rule_id"]=="PHI_STORAGE"]==[2]
