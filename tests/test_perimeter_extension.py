import pytest
from veriops.security_perimeter import analyze_sources,review_http_headers,review_redirect
from veriops.assurance_models import digest

def response(*headers):
    return ("HTTP/1.1 200 OK\r\n"+"\r\n".join(headers)+"\r\n\r\n").encode()
def test_cookie_and_frame_semantics():
    r=review_http_headers(response("Content-Security-Policy: frame-ancestors *",
        "Set-Cookie: __Host-session=synthetic; SameSite=None; Domain=example.invalid",
        "Access-Control-Allow-Origin: *","Access-Control-Allow-Credentials: TRUE"))
    rules={x["rule_id"] for x in r["findings"]}
    assert {"FRAME_POLICY_NOT_OBSERVED","COOKIE_HOST_PREFIX_INVALID","COOKIE_SAMESITE_NONE_WITHOUT_SECURE","CORS_WILDCARD_CREDENTIALS"}<=rules
    assert "synthetic" not in str(r)
    assert r["artifact_sha256"]==digest({k:v for k,v in r.items() if k!="artifact_sha256"})
    with pytest.raises(ValueError):review_http_headers(response("Set-Cookie: x=fixture; SameSite=Lax; SameSite=None"))
    with pytest.raises(ValueError):review_http_headers(response("Set-Cookie: invalid"))
    safe=review_http_headers(response("Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "X-Content-Type-Options: nosniff","Content-Security-Policy: frame-ancestors 'none'",
        "Set-Cookie: __Host-session=fixture; Secure; HttpOnly; SameSite=Lax; Path=/"))
    assert safe["findings"]==[]

def test_static_explicit_config_only():
    rows,cut=analyze_sources([("nginx.conf","# proxy_cookie_flags session nosecure;\nproxy_cookie_flags session nosecure;\nlocation = /debug {\n}\n")])
    assert not cut and {r["rule_id"] for r in rows}=={"NGINX_COOKIE_FLAG_DISABLED","DEBUG_ROUTE_DECLARED"}
    assert [r["line"] for r in rows]==[2,3]

def test_redirect_exact_authority():
    for location,good in [("https://localhost:8443/",True),("https://localhost:8443/?x=1",False),("https://localhost:8443/other",False),("https://other.invalid:8443/",False)]:
        raw=("HTTP/1.1 308 Permanent Redirect\r\nLocation: "+location+"\r\n\r\n").encode()
        assert (review_redirect(raw,"localhost",8443)["status"]=="EXPECTED_REDIRECT_OBSERVED")==good

def test_loopback_existing_certificate_fixture(tmp_path,monkeypatch):
    # Run the existing real generated-CA fixture, checking the new SAN evidence
    # on each successfully verified handshake without contacting a live target.
    from veriops import security_perimeter as perimeter
    from test_assurance_extensions import test_live_tls_handshake_expiry_hostname_and_rate_limit
    original=perimeter.inspect_local_tls
    verified=[]
    def checked(*args,**kwargs):
        r=original(*args,**kwargs)
        if r["status"]=="verified":
            assert r["san_hostname_verified"] is True
            verified.append(r)
        return r
    monkeypatch.setattr(perimeter,"inspect_local_tls",checked)
    test_live_tls_handshake_expiry_hostname_and_rate_limit(tmp_path,monkeypatch)
    assert len(verified)==2


def test_live_redirect_and_cn_only_rejection(tmp_path,monkeypatch):
    import hashlib,json,socket,ssl,threading
    from datetime import datetime,timedelta,timezone
    from cryptography import x509
    from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import hashes,serialization
    from veriops.security_perimeter import inspect_local_tls,_probe_last
    now=datetime.now(timezone.utc)
    ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Synthetic redirect CA")])
    ca=(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=False,decipher_only=False),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),critical=False).sign(ca_key,hashes.SHA256()))
    ca_file=tmp_path/"ca.pem";ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    monkeypatch.setenv("SSL_CERT_FILE",str(ca_file))
    def context(san):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        builder=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"localhost")]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=45))
            .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=True,data_encipherment=False,key_agreement=False,key_cert_sign=False,crl_sign=False,encipher_only=False,decipher_only=False),critical=True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False))
        if san:builder=builder.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),critical=False)
        cert=builder.sign(ca_key,hashes.SHA256())
        cp=tmp_path/"server.pem";kp=tmp_path/"server.key"
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        kp.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(cp),str(kp));return ctx
    def serve_case(san):
        ctx=context(san);errors=[];observations=[]
        with socket.socket() as tls_server,socket.socket() as http_server:
            for server in (tls_server,http_server):
                server.bind(("127.0.0.1",0));server.listen(1);server.settimeout(4)
            tls_port=tls_server.getsockname()[1];http_port=http_server.getsockname()[1]
            targets=[f"127.0.0.1:{tls_port}",f"127.0.0.1:{http_port}"]
            monkeypatch.setenv("VERIOPS_ALLOWED_TARGETS",",".join(targets))
            for target in targets:_probe_last.pop(target,None)
            policy=tmp_path/"policy.json"
            policy.write_text(json.dumps({"scope":"approved_loopback_fixture","address":"127.0.0.1","port":tls_port,"hostname":"localhost","timeout_seconds":2,"requests_per_minute":1,"http_redirect_port":http_port}))
            checksum=hashlib.sha256(policy.read_bytes()).hexdigest()
            def serve_tls():
                try:
                    stream,_=tls_server.accept()
                    with stream:
                        stream.settimeout(3)
                        with ctx.wrap_socket(stream,server_side=True):pass
                except ssl.SSLError:
                    if san:errors.append("tls_error")
                except OSError:errors.append("tls_socket")
            def serve_redirect():
                try:
                    stream,_=http_server.accept()
                    with stream:
                        stream.settimeout(2)
                        raw=b""
                        while b"\r\n\r\n" not in raw and len(raw)<2048:
                            part=stream.recv(512)
                            if not part:break
                            raw+=part
                        observations.append(raw)
                        stream.sendall(f"HTTP/1.1 308 Permanent Redirect\r\nLocation: https://localhost:{tls_port}/\r\nConnection: close\r\n\r\n".encode())
                except socket.timeout:
                    if san:errors.append("http_timeout")
                except OSError:errors.append("http_socket")
            t=threading.Thread(target=serve_tls,daemon=True);h=threading.Thread(target=serve_redirect,daemon=True)
            t.start();h.start()
            try:
                report=inspect_local_tls(policy,checksum)
                assert inspect_local_tls(policy,checksum)["status"]=="rate_limited"
            finally:
                t.join(5);h.join(5)
                for target in targets:_probe_last.pop(target,None)
            assert not t.is_alive() and not h.is_alive() and not errors
            if san:
                assert report["status"]=="verified" and report["san_hostname_verified"]
                assert report["days_to_expiry"]>=43
                assert report["http_redirect"]["status"]=="EXPECTED_REDIRECT_OBSERVED"
                assert observations==[f"HEAD / HTTP/1.1\r\nHost: localhost:{http_port}\r\nConnection: close\r\n\r\n".encode()]
            else:
                assert report["status"]=="certificate_verification_failed"
                assert report["http_redirect"]["status"]=="INCOMPLETE_EVIDENCE"
                assert not observations
            assert report["artifact_sha256"]==digest({k:v for k,v in report.items() if k!="artifact_sha256"})
    serve_case(True)
    serve_case(False)
