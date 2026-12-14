import ast
import pytest
from veriops.remediation_guard import verify_scoped
from veriops.security_perimeter import analyze_sources
from veriops.reachability_triage import annotate
from veriops.adversarial_qa import evaluate_bola
from veriops.release_attestation import build,verify_signature
from veriops.production_acceptance import canonical
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

BEFORE="def f(items=[]):\n    items.append(1)\n    return items\n"
AFTER="_veriops_missing = object()\n\ndef f(items=_veriops_missing):\n    if items is _veriops_missing:\n        items = []\n    items.append(1)\n    return items\n"
def test_structural_gate():
    assert verify_scoped(BEFORE,AFTER)["allowed"]
    assert not verify_scoped(BEFORE,AFTER.replace("append(1)","append(2)"))["allowed"]
    assert not verify_scoped(BEFORE,AFTER+"\nprint('unexpected')\n")["allowed"]
    assert not verify_scoped(BEFORE,AFTER.replace("return items","return []"))["allowed"]

def test_perimeter_leads_no_raw_config():
    findings,truncated=analyze_sources([("nginx.conf","ssl_protocols TLSv1.0 TLSv1.2;\nssl_ciphers RC4;\n# ssl_protocols TLSv1.1;\n"),("notes.txt","ssl_protocols TLSv1.1;")])
    assert not truncated
    assert [x["rule_id"] for x in findings]==["TLS_LEGACY","TLS_WEAK_CIPHER"]
    assert findings[0]["line"]==1
    assert "TLSv1.0" not in str(findings)

def test_reachability_never_claims_dead_code():
    items=[("app.py","@app.get('/orders')\ndef route():\n    helper()\n\ndef helper():\n    return 1\n\ndef unknown():\n    return 2\n")]
    graph={"calls":[{"file":"app.py","caller":"route","target_file":"app.py","target_symbol":"helper","evidence":"direct_static_candidate"}]}
    rows=annotate(graph,items,[{"file":"app.py","line":6,"severity":"HIGH"},{"file":"app.py","line":9,"severity":"HIGH"}])
    assert rows[0]["reachability"]["tag"]=="REACHABLE_FROM_ENTRYPOINT"
    assert rows[1]["reachability"]["tag"]=="UNKNOWN"
    assert rows[1]["severity"]=="HIGH"

def test_paired_authorization_requires_positive_control():
    fixture={"owner_context_digest":"a"*64,"foreign_context_digest":"b"*64,"resource_digest":"c"*64,"owner_status":200,"foreign_status":403,"fixture_scope":"synthetic"}
    assert evaluate_bola(fixture)["verdict"]=="DENIAL_OBSERVED"
    assert evaluate_bola({**fixture,"foreign_status":200})["verdict"]=="REVIEW_POTENTIAL_CROSS_TENANT_ACCESS"
    assert evaluate_bola({**fixture,"owner_status":404})["verdict"]=="INCONCLUSIVE_OWNER_CONTROL"
    with pytest.raises(ValueError):evaluate_bola({**fixture,"foreign_context_digest":"a"*64})

def test_evidence_manifest_determinism_and_signature():
    rev="a"*40;reports={"perimeter":{"revision":rev,"findings":[]}}
    report=build(rev,"2026-12-14T12:00:00Z",reports)
    assert report==build(rev,"2026-12-14T12:00:00Z",reports)
    assert report["manifest"]["production_approved"] is False
    key=Ed25519PrivateKey.generate()
    pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    sig=key.sign(canonical(report["manifest"]))
    assert verify_signature(report["manifest"],sig,pub)
    assert not verify_signature({**report["manifest"],"production_approved":True},sig,pub)
    with pytest.raises(ValueError):build("b"*40,"2026-12-14T12:00:00Z",reports)


def test_original_detector_replay_rejects_tampering():
    from veriops.closed_loop import replay_scoped,valid_scoped_replay
    from veriops.remediation_guard import verify_scoped
    rev="a"*40;patch="b"*64
    proof=replay_scoped("src/fixture.py",BEFORE,AFTER,rev,patch)
    assert proof["passed"] and proof["before_hits"]==1 and proof["after_hits"]==0
    assert valid_scoped_replay(proof,rev,patch)
    assert not valid_scoped_replay({**proof,"after_hits":1},rev,patch)
    assert not valid_scoped_replay(proof,"c"*40,patch)
    assert not valid_scoped_replay(proof,rev,"d"*64)
    assert not verify_scoped(BEFORE,AFTER+"# noqa\n")["allowed"]
    assert not replay_scoped("src/fixture.py",BEFORE,BEFORE,rev,patch)["passed"]

def test_perimeter_recheck_and_report_on_committed_bytes(tmp_path):
    import subprocess
    from veriops.enterprise_lab import run
    from veriops.assurance_models import digest
    def git(*args):
        return subprocess.check_output(["git","-C",str(tmp_path),*args],text=True).strip()
    git("init","-q")
    config=tmp_path/"nginx.conf"
    config.write_text("ssl_protocols TLSv1.0 TLSv1.2;\n")
    git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","before")
    before=git("rev-parse","HEAD")
    config.write_text("ssl_protocols TLSv1.2 TLSv1.3;\n")
    git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","after")
    after=git("rev-parse","HEAD")
    config.write_text("ssl_protocols TLSv1.0;\n")
    report=run(tmp_path,before,"security-perimeter")
    row=report["findings"][0]
    assert row["confidence"]=="HEURISTIC_UNVERIFIED" and not row["automatic_candidate"]
    evidence=row["evidence"][0]
    assert evidence["artifact_sha256"]==digest({k:v for k,v in evidence.items() if k!="artifact_sha256"})
    replay=run(tmp_path,after,"perimeter-recheck",before)
    assert replay["rechecks"][0]["status"]=="RULE_MATCH_CLEARED"
    assert replay["production_approved"] is False
    bundle=run(tmp_path,after,"assurance-report")
    assert bundle["manifest"]["production_approved"] is False
    assert bundle["reports"]["security_perimeter"]["findings"]==[]

def test_tls_policy_denies_before_socket(tmp_path,monkeypatch):
    import hashlib,json,socket
    from veriops.security_perimeter import inspect_local_tls
    def forbidden(*args,**kwargs):
        pytest.fail("socket created before policy validation")
    monkeypatch.setattr(socket,"socket",forbidden)
    policy=tmp_path/"target.json"
    data={"scope":"approved_loopback_fixture","address":"127.0.0.1","port":8443,"hostname":"localhost"}
    policy.write_text(json.dumps(data))
    monkeypatch.delenv("VERIOPS_ALLOWED_TARGETS",raising=False)
    with pytest.raises(ValueError,match="allowlisted"):
        inspect_local_tls(policy,hashlib.sha256(policy.read_bytes()).hexdigest())
    monkeypatch.setenv("VERIOPS_ALLOWED_TARGETS","127.0.0.1:8443")
    with pytest.raises(ValueError,match="digest"):
        inspect_local_tls(policy,"0"*64)
    data["address"]="192.0.2.1";policy.write_text(json.dumps(data))
    with pytest.raises(ValueError,match="loopback"):
        inspect_local_tls(policy,hashlib.sha256(policy.read_bytes()).hexdigest())


def test_manifest_recomputes_report_contents_and_trusted_signature():
    from veriops.release_attestation import verify_bundle
    rev="a"*40
    reports={"perimeter":{"revision":rev,"findings":[]}}
    export=build(rev,"2026-12-14T12:00:00Z",reports)
    manifest=export["manifest"]
    verified=verify_bundle(manifest,export["sha256"],reports)
    assert verified["integrity_verified"] is True and verified["signature_verified"] is False
    assert verified["production_approved"] is False
    key=Ed25519PrivateKey.generate()
    pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    sig=key.sign(canonical(manifest))
    assert verify_bundle(manifest,export["sha256"],reports,signature=sig,public_key=pub)["signature_verified"]
    with pytest.raises(ValueError,match="integrity"):
        verify_bundle(manifest,export["sha256"],{"perimeter":{"revision":rev,"findings":[{"rule_id":"changed"}]}})
    with pytest.raises(ValueError,match="integrity"):
        verify_bundle({**manifest,"production_approved":True},export["sha256"],reports)
    with pytest.raises(ValueError,match="signature"):
        verify_bundle(manifest,export["sha256"],reports,signature=bytes(64),public_key=pub)
    with pytest.raises(ValueError,match="Unredacted"):
        verify_bundle(manifest,export["sha256"],{"perimeter":{"revision":rev,"password":"synthetic-placeholder"}})

def test_static_performance_budget_rejects_incomplete_and_regressed_samples():
    from veriops.performance_profile import compare_profiles
    from veriops.assurance_models import digest
    def profile(revision,times,files=10,skipped=0):
        return {"revision":revision,"platform":"Linux-x86_64","samples":[{"wall_ms":v,"files":files,"skipped":skipped} for v in times]}
    before=profile("a"*40,[300,100,102,104,106])
    after=profile("b"*40,[300,110,112,114,116])
    result=compare_profiles(before,after,max_regression_pct=10,absolute_slack_ms=0)
    assert result["status"]=="WITHIN_OBSERVED_BUDGET"
    assert result["production_approved"] is False
    assert result["artifact_sha256"]==digest({k:v for k,v in result.items() if k!="artifact_sha256"})
    assert compare_profiles(before,profile("b"*40,[300,100,100,100,200]),max_regression_pct=10,absolute_slack_ms=0)["status"]=="OBSERVED_BUDGET_EXCEEDED"
    for bad in (profile("b"*40,[1,2]),profile("b"*40,[1,2,3,4,5],skipped=1),profile("b"*40,[1,2,3,4,5],files=11),profile("b"*40,[1,2,3,4,float("nan")])):
        with pytest.raises(ValueError):compare_profiles(before,bad)
    with pytest.raises(ValueError):compare_profiles(before,after,max_regression_pct=-1)

def test_contract_loader_rejects_duplicate_and_removed_request_fields():
    from veriops.contract_compatibility import parse,compare
    with pytest.raises(ValueError,match="Duplicate"):
        parse('openapi: "3.0.0"\npaths: {}\npaths: {}\n')
    def spec(properties):
        return {"openapi":"3.0.0","paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":properties}}}},"responses":{"200":{"description":"ok"}}}}}}
    old=spec({"name":{"type":"string"},"note":{"type":"string"}})
    new=spec({"name":{"type":"string"}})
    assert any(row["rule_id"]=="CONTRACT_PROPERTY" and "/request/" in row["location"] for row in compare(old,new)["findings"])


def test_live_tls_handshake_expiry_hostname_and_rate_limit(tmp_path,monkeypatch):
    import hashlib,json,socket,ssl,threading
    from datetime import datetime,timedelta,timezone
    from cryptography import x509
    from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import hashes
    from veriops.security_perimeter import inspect_local_tls,_probe_last
    from veriops.assurance_models import digest

    now=datetime.now(timezone.utc)
    ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"VeriOps synthetic QA CA")])
    ca=(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=False,decipher_only=False),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),critical=False)
        .sign(ca_key,hashes.SHA256()))
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"localhost")])
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(ca_name)
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=5))
          .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
          .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),critical=False)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
          .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=True,data_encipherment=False,key_agreement=False,key_cert_sign=False,crl_sign=False,encipher_only=False,decipher_only=False),critical=True)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False)
          .sign(ca_key,hashes.SHA256()))
    ca_file=tmp_path/"ca.pem";ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    cert_file=tmp_path/"server.pem";cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file=tmp_path/"server.key";key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    monkeypatch.setenv("SSL_CERT_FILE",str(ca_file))
    server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.minimum_version=ssl.TLSVersion.TLSv1_2
    server_context.load_cert_chain(str(cert_file),str(key_file))
    def probe(hostname,inspect_http=False):
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1",0));listener.listen(1);listener.settimeout(6)
            port=listener.getsockname()[1];target=f"127.0.0.1:{port}"
            monkeypatch.setenv("VERIOPS_ALLOWED_TARGETS",target)
            monkeypatch.delitem(_probe_last,target,raising=False)
            policy=tmp_path/"target.json"
            policy.write_text(json.dumps({"scope":"approved_loopback_fixture","address":"127.0.0.1","port":port,"hostname":hostname,"timeout_seconds":3,"requests_per_minute":1,"inspect_http_headers":inspect_http}))
            checksum=hashlib.sha256(policy.read_bytes()).hexdigest()
            failures=[]
            def serve():
                try:
                    stream,_=listener.accept()
                    with stream:
                        stream.settimeout(3)
                        with server_context.wrap_socket(stream,server_side=True) as tls:
                            if inspect_http:
                                request=bytearray()
                                while b"\r\n\r\n" not in request and len(request)<2048:
                                    chunk=tls.recv(512)
                                    if not chunk:break
                                    request.extend(chunk)
                                expected=f"HEAD / HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n".encode()
                                if bytes(request)!=expected:failures.append("Unexpected fixture request")
                                tls.sendall(b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=60\r\nSet-Cookie: synthetic=fixture-only; Path=/\r\nConnection: close\r\n\r\n")
                except ssl.SSLError:
                    if hostname=="localhost":failures.append("Unexpected TLS alert")
                except OSError:failures.append("Fixture socket failure")
            thread=threading.Thread(target=serve,daemon=True);thread.start()
            try:
                result=inspect_local_tls(policy,checksum)
                assert inspect_local_tls(policy,checksum)["status"]=="rate_limited"
            finally:
                thread.join(7);_probe_last.pop(target,None)
            assert not thread.is_alive() and not failures
            assert result["artifact_sha256"]==digest({k:v for k,v in result.items() if k!="artifact_sha256"})
            return result
    valid=probe("localhost")
    assert valid["status"]=="verified" and valid["protocol"] in {"TLSv1.2","TLSv1.3"}
    assert valid["expiry_severity"]=="CRITICAL"
    assert valid["certificate_sha256"]==hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    assert probe("wrong.example.invalid")["status"]=="certificate_verification_failed"
    observed=probe("localhost",True)
    assert observed["status"]=="verified" and observed["http_headers"]["status"]=="HEADERS_OBSERVED"
    assert {x["rule_id"] for x in observed["http_headers"]["findings"]} >= {"HSTS_SHORT_MAX_AGE","COOKIE_SECURE_NOT_OBSERVED","COOKIE_HTTPONLY_NOT_OBSERVED"}
    assert "fixture-only" not in str(observed)
    assert observed["http_headers"]["artifact_sha256"]==digest({k:v for k,v in observed["http_headers"].items() if k!="artifact_sha256"})



def test_impact_includes_complete_compiler_calls_and_old_dependencies(tmp_path):
    import subprocess
    from veriops.semantic_index import affected
    def git(*args):
        return subprocess.check_output(["git","-C",str(tmp_path),*args],text=True).strip()
    git("init","-q")
    target=tmp_path/"Service.java";target.write_text("class Service {}\n")
    git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","old")
    base=git("rev-parse","HEAD")
    target.write_text("class Service { int value = 1; }\n")
    git("add",".");git("-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","new")
    head=git("rev-parse","HEAD")
    def snapshot(root,ref):
        java={"status":"checked","errors":0,"skipped":0,"internal_calls":[{"from":"Controller.java","to":"Service.java","evidence":"compiler_resolved_declaration"}]} if ref==base else {"status":"checked","errors":0,"skipped":0,"internal_calls":[]}
        ts={"status":"partial","errors":0,"skipped":1,"internal_calls":[{"from":"Unproven.ts","to":"Service.java","evidence":"compiler_resolved_declaration"}]}
        return {"revision":ref,"imports":[{"from":"tests/controller.spec.ts","to":"Controller.java"}],"calls":[],"compiler_index":{"semantic_checks":{"java":java,"typescript":ts}}}
    result=affected(tmp_path,base,ref=head,indexer=snapshot)
    assert result["changed"]==["Service.java"]
    assert set(result["affected"])=={"Service.java","Controller.java","tests/controller.spec.ts"}
    assert result["semantic_call_edges"]==1
    assert result["suggested_tests"]==["tests/controller.spec.ts"]
    assert result["full_regression_required"] is True
    assert all(not row["complete"] for row in result["semantic_coverage"] if row["language"]=="typescript")


def test_http_header_evidence_safe_control_and_ambiguous_response():
    from veriops.security_perimeter import review_http_headers,MAX_HEADER_BYTES
    from veriops.assurance_models import digest
    safe=(b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
          b"Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n"
          b"X-Content-Type-Options: nosniff\r\nSet-Cookie: session=fixture-value; Secure; HttpOnly; SameSite=Lax\r\n\r\n")
    report=review_http_headers(safe)
    assert report["findings"]==[]
    assert report["cookie_attribute_counts"]=={"observed":1,"secure_missing":0,"httponly_missing":0,"samesite_strict_or_lax_missing":0}
    assert "fixture-value" not in str(report)
    assert report["artifact_sha256"]==digest({k:v for k,v in report.items() if k!="artifact_sha256"})
    weak=(b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=0\r\n"
          b"Content-Security-Policy: script-src 'unsafe-inline'\r\n"
          b"Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\n"
          b"Set-Cookie: session=fixture-value\r\n\r\n")
    rules={x["rule_id"] for x in review_http_headers(weak)["findings"]}
    assert rules >= {"HSTS_SHORT_MAX_AGE","HSTS_SUBDOMAINS_MISSING","CSP_UNSAFE_DIRECTIVE","NOSNIFF_MISSING_OR_INVALID","FRAME_POLICY_NOT_OBSERVED","CORS_WILDCARD_CREDENTIALS","COOKIE_SECURE_NOT_OBSERVED","COOKIE_HTTPONLY_NOT_OBSERVED","COOKIE_SAMESITE_REVIEW"}
    for invalid in (b"HTTP/1.1 200 OK\r\n",b"HTTP/1.1 100 Continue\r\n\r\n",safe[:-2]+b"X-Content-Type-Options: invalid\r\n\r\n",b"x"*(MAX_HEADER_BYTES+1)):
        with pytest.raises(ValueError):review_http_headers(invalid)


def test_optional_resource_budgets_fail_closed():
    from veriops.performance_profile import compare_profiles
    from veriops.assurance_models import digest
    def sample(rev,cpu,rss,cache):
        return {"revision":rev,"platform":"Linux-x86_64","isolated_profile_process":True,"process_lifetime_peak_rss_bytes":rss,"cache_payload_bytes":cache,"samples":[{"files":10,"skipped":0,"wall_ms":100,"process_cpu_ms":cpu} for _ in range(5)]}
    before=sample("a"*40,80,1000000,100)
    head=sample("b"*40,90,1100000,150)
    kwargs={"max_cpu_regression_pct":20,"max_peak_rss_regression_pct":20,"max_cache_payload_bytes":200,"absolute_slack_ms":0}
    good=compare_profiles(before,head,**kwargs)
    assert good["status"]=="WITHIN_OBSERVED_BUDGET"
    assert all(v["passed"] for v in good["resource_checks"].values())
    assert good["artifact_sha256"]==digest({k:v for k,v in good.items() if k!="artifact_sha256"})
    bad=compare_profiles(before,sample("b"*40,120,1400000,201),**kwargs)
    assert bad["status"]=="OBSERVED_BUDGET_EXCEEDED"
    assert not any(v["passed"] for v in bad["resource_checks"].values())
    with pytest.raises(ValueError,match="Separate process"):
        compare_profiles(before,{**head,"isolated_profile_process":False},**kwargs)
    with pytest.raises(ValueError,match="Incomplete CPU"):
        compare_profiles(before,{**head,"samples":[{"files":10,"skipped":0,"wall_ms":100} for _ in range(5)]},**kwargs)
    with pytest.raises(ValueError,match="Incomplete cache"):
        compare_profiles(before,{**head,"cache_payload_bytes":None},**kwargs)


def test_phi_direct_call_binding_and_argument_negative_controls():
    import ast,re
    from veriops.taint import trace_phi
    def scan(source):
        return trace_phi(ast.parse(source),"src/service.py",re.compile(r"^patient_id$"),{"info"},set())
    base="def helper(value):\n    logger.info(value)\n"
    positive=base+"@app.get('/fixture')\ndef route(patient_id):\n    helper(patient_id)\n"
    rows=scan(positive)
    assert len(rows)==1 and rows[0]["line"]==2
    assert [node["line"] for node in rows[0]["taint_chain"]]==[4,5,2]
    assert len(scan("def helper(*, value):\n    logger.info(value)\ndef route(patient_id):\n    helper(value=patient_id)\n"))==1
    for body in (
        "def route(patient_id, helper):\n    helper(patient_id)\n",
        "def route(patient_id):\n    helper = other\n    helper(patient_id)\n",
        "def route(patient_id):\n    helper(*patient_id)\n",
        "def route(patient_id):\n    helper(value=patient_id, **extra)\n",
        "def route(patient_id):\n    helper(patient_id, value=patient_id)\n",
        "def route(patient_id):\n    helper(unknown=patient_id)\n",
        "def route(patient_id):\n    helper(patient_id)\nhelper = replacement\n",
        "def route(patient_id):\n    helper(patient_id)\nfrom other import *\n",
    ):
        assert scan(base+body)==[],body
    assert scan("def helper(value, /):\n    logger.info(value)\ndef route(patient_id):\n    helper(value=patient_id)\n")==[]


def test_mutation_authorization_requires_distinct_context_and_effective_control():
    from veriops.adversarial_qa import evaluate_mutation_authorization
    from veriops.assurance_models import digest
    fixture={"fixture_scope":"synthetic","revision":"a"*40,"operation":"cancel",
        "resource_digest":"b"*64,"owner_context_digest":"c"*64,"restricted_context_digest":"d"*64,
        "before_state_sha256":"e"*64,"after_denial_sha256":"e"*64,"after_control_sha256":"f"*64,
        "denied_status":403,"control_status":200}
    report=evaluate_mutation_authorization(fixture)
    assert report["verdict"]=="DENIAL_AND_MUTATION_CONTROL_OBSERVED" and report["production_approved"] is False
    assert report["artifact_sha256"]==digest({k:v for k,v in report.items() if k!="artifact_sha256"})
    for patch,verdict in [
        ({"after_control_sha256":"e"*64},"INCONCLUSIVE_CONTROL_NO_STATE_CHANGE"),
        ({"after_denial_sha256":"f"*64},"OBSERVED_STATE_CHANGED_AFTER_DENIAL"),
        ({"denied_status":200},"EXPECTED_DENIAL_NOT_OBSERVED"),
        ({"control_status":404},"INCONCLUSIVE_CONTROL_STATUS")]:
        assert evaluate_mutation_authorization({**fixture,**patch})["verdict"]==verdict
    for patch in ({"restricted_context_digest":"c"*64},{"revision":"main"},{"denied_status":True},{"body":"raw fixture"},{"operation":"https://example.invalid"}):
        with pytest.raises(ValueError):evaluate_mutation_authorization({**fixture,**patch})
