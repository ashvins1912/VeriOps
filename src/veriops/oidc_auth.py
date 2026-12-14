"""Opt-in validation of issuer-pinned JWT access tokens; never fetch token URLs."""
import json
import hashlib
import base64
import os
import re
import stat
from pathlib import Path
from urllib.parse import urlsplit

MAX_TOKEN=8192
MAX_CONFIG=512*1024
SAFE_ID=re.compile(r"[A-Za-z0-9_.:-]{1,128}")

def _strict_object(raw):
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError("Duplicate JSON identity field.")
            result[key]=value
        return result
    def invalid(value):
        raise ValueError("Nonfinite identity field.")
    value=json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
    if not isinstance(value,dict):raise ValueError("JSON object required.")
    return value

def _jwt_segment(segment):
    if not segment or not re.fullmatch(r"[A-Za-z0-9_-]+",segment):
        raise ValueError("Invalid JWT encoding.")
    return _strict_object(base64.urlsafe_b64decode(segment+"="*((-len(segment))%4)))

def _text(value,limit=256):
    return isinstance(value,str) and 1<=len(value)<=limit and not any(ord(c)<32 or ord(c)==127 for c in value)

class OidcVerifier:
    def __init__(self,config):
        import jwt
        if not isinstance(config,dict) or set(config)!={"issuer","audience","clients","keys","principals"}:
            raise ValueError("Invalid OIDC configuration.")
        issuer,aud=config["issuer"],config["audience"]
        if not _text(issuer,1024) or not _text(aud):raise ValueError("Invalid OIDC issuer or audience.")
        url=urlsplit(issuer)
        if url.scheme!="https" or not url.hostname or url.username or url.password or url.query or url.fragment:
            raise ValueError("OIDC issuer must be an explicit HTTPS origin/path.")
        clients=config["clients"]
        if not isinstance(clients,list) or not 1<=len(clients)<=64 or any(not _text(x) for x in clients) or len(set(clients))!=len(clients):
            raise ValueError("Invalid OIDC client allowlist.")
        self.issuer=issuer;self.audience=aud;self.clients=set(clients)
        self.keys={}
        keys=config["keys"]
        if not isinstance(keys,list) or not 1<=len(keys)<=8:raise ValueError("Invalid OIDC key set.")
        for key in keys:
            if not isinstance(key,dict) or not {"kid","kty","n","e"}<=key.keys() or set(key)-{"kid","kty","n","e","alg","use","key_ops"}:
                raise ValueError("Only public RSA signing keys are supported.")
            kid=key["kid"]
            if not _text(kid,128) or kid in self.keys or key["kty"]!="RSA" or key.get("alg","RS256")!="RS256" or key.get("use","sig")!="sig" or key.get("key_ops",["verify"])!=["verify"]:
                raise ValueError("Invalid OIDC signing key.")
            if not _text(key["n"],1400) or not _text(key["e"],16):raise ValueError("Invalid OIDC key material.")
            try:public=jwt.PyJWK.from_dict(key,algorithm="RS256").key
            except Exception:raise ValueError("Invalid OIDC public key.") from None
            if not 2048<=public.key_size<=8192:raise ValueError("Invalid RSA key size.")
            self.keys[kid]=public
        self.principals={}
        principals=config["principals"]
        if not isinstance(principals,list) or len(principals)>10000:raise ValueError("Invalid principal mapping.")
        for entry in principals:
            if not isinstance(entry,dict) or set(entry)!={"subject","tenant_id","role"}:raise ValueError("Invalid principal mapping.")
            sub,tenant,role=(entry[k] for k in ("subject","tenant_id","role"))
            if not _text(sub,512) or sub in self.principals or not isinstance(tenant,str) or not SAFE_ID.fullmatch(tenant) or role not in {"viewer","operator","qa","admin"}:
                raise ValueError("Invalid principal mapping.")
            self.principals[sub]={"tenant_id":tenant,"role":role}

    def verify(self,token):
        import jwt
        if not isinstance(token,str) or not 32<=len(token)<=MAX_TOKEN or token.count(".")!=2 or not token.isascii():return None
        try:
            # Reject ambiguous duplicate fields before signature/claim verification.
            # This parses untrusted data only; PyJWT still verifies the original token.
            parts=token.split(".")
            header=_jwt_segment(parts[0])
            _jwt_segment(parts[1])
            if header.get("alg")!="RS256" or header.get("typ") not in {"at+jwt","application/at+jwt"} or not _text(header.get("kid"),128) or set(header)-{"alg","typ","kid"}:
                return None
            key=self.keys.get(header["kid"])
            if key is None:return None
            claims=jwt.decode(token,key,algorithms=["RS256"],issuer=self.issuer,audience=self.audience,leeway=30,
                              options={"require":["iss","aud","sub","exp","iat","client_id","jti"],"strict_aud":True})
            if type(claims["exp"]) is not int or type(claims["iat"]) is not int or not 0<claims["exp"]-claims["iat"]<=3600:
                return None
            if "nbf" in claims and type(claims["nbf"]) is not int:return None
            if not _text(claims["sub"],512) or not _text(claims["client_id"]) or claims["client_id"] not in self.clients or not _text(claims["jti"],512):
                return None
            mapped=self.principals.get(claims["sub"])
            return {**mapped,"actor":"oidc:"+hashlib.sha256((self.issuer+"\0"+claims["sub"]).encode()).hexdigest()} if mapped else None
        except (jwt.PyJWTError,ValueError,TypeError,OverflowError,RecursionError):
            return None

def configured_verifier():
    path=os.environ.get("VERIOPS_OIDC_CONFIG_FILE")
    if not path:return None
    file=Path(path)
    if not file.is_absolute() or file.is_symlink():raise ValueError("OIDC configuration requires an absolute regular file.")
    fd=os.open(file,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>MAX_CONFIG or (os.name=="posix" and info.st_mode&0o022):
            raise ValueError("OIDC configuration is unsafe or oversized.")
        data=stream.read(MAX_CONFIG+1)
    if len(data)>MAX_CONFIG:raise ValueError("OIDC configuration exceeds budget.")
    return OidcVerifier(_strict_object(data))
