import json
from types import SimpleNamespace
from veriops.enterprise_sso import public_config

def test_sso_config_is_opt_in_and_issuer_bound(monkeypatch):
    verifier=SimpleNamespace(issuer="https://id.example.invalid/tenant",clients={"browser"})
    cfg={"authorization_endpoint":"https://id.example.invalid/authorize","token_endpoint":"https://id.example.invalid/token","client_id":"browser","redirect_uri":"https://app.example.invalid/enterprise","scope":"openid veriops"}
    monkeypatch.delenv("VERIOPS_ENTERPRISE_SSO_CONFIG",raising=False)
    assert public_config(verifier)=={"enabled":False}
    monkeypatch.setenv("VERIOPS_ENTERPRISE_SSO_CONFIG",json.dumps(cfg))
    assert public_config(verifier)=={"enabled":True,**cfg}
    assert public_config(None)=={"enabled":False}
    for override in ({"token_endpoint":"https://other.example.invalid/token"},{"redirect_uri":"http://app.example.invalid/enterprise"},{"redirect_uri":"https://app.example.invalid/elsewhere"},{"client_id":"unknown"},{"scope":"profile"},{"client_secret":"never expose"}):
        monkeypatch.setenv("VERIOPS_ENTERPRISE_SSO_CONFIG",json.dumps({**cfg,**override}))
        assert public_config(verifier)=={"enabled":False}
    monkeypatch.setenv("VERIOPS_ENTERPRISE_SSO_CONFIG",json.dumps(cfg)[:-1]+',"client_id":"browser"}')
    assert public_config(verifier)=={"enabled":False}
