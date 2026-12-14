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
