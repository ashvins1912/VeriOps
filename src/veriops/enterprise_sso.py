"""Explicit public-client configuration for browser authorization-code + PKCE."""
import json
import os
from urllib.parse import urlsplit
from .oidc_auth import _strict_object

def public_config(verifier):
    raw=os.environ.get("VERIOPS_ENTERPRISE_SSO_CONFIG")
    if not raw or verifier is None:return {"enabled":False}
    try:
        config=_strict_object(raw)
        if set(config)!={"authorization_endpoint","token_endpoint","client_id","redirect_uri","scope"}:raise ValueError()
        if any(not isinstance(v,str) or not 1<=len(v)<=1024 or any(ord(c)<33 or ord(c)==127 for c in v) for k,v in config.items() if k!="scope"):raise ValueError()
        issuer=urlsplit(verifier.issuer)
        for name in ("authorization_endpoint","token_endpoint","redirect_uri"):
            u=urlsplit(config[name])
            if u.scheme!="https" or not u.hostname or u.username or u.password or u.query or u.fragment:raise ValueError()
            if name!="redirect_uri" and (u.scheme,u.netloc)!=(issuer.scheme,issuer.netloc):raise ValueError()
            if name=="redirect_uri" and u.path!="/enterprise":raise ValueError()
        if config["client_id"] not in verifier.clients:raise ValueError()
        scope=config["scope"]
        if not isinstance(scope,str) or len(scope)>512 or "openid" not in scope.split() or any(not x.isascii() or not x.replace(":","").replace(".","").replace("-","").replace("_","").isalnum() for x in scope.split()):raise ValueError()
        return {"enabled":True,**config}
    except (ValueError,TypeError,KeyError):return {"enabled":False}
