import json
import time
import pytest
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from veriops.oidc_auth import OidcVerifier,configured_verifier

@pytest.fixture(scope="module")
def setup():
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    jwk=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update(kid="qa",alg="RS256",use="sig")
    cfg={"issuer":"https://issuer.example.invalid/","audience":"veriops-api","clients":["qa"],"keys":[jwk],"principals":[{"subject":"alice","tenant_id":"tenant-a","role":"viewer"}]}
    return key,cfg

def test_access_tokens_require_signature_issuer_audience_and_static_mapping(setup):
    key,cfg=setup
    verify=OidcVerifier(cfg)
    now=int(time.time())
    claims={"iss":cfg["issuer"],"aud":cfg["audience"],"sub":"alice","iat":now,"exp":now+300,"client_id":"qa","jti":"id","tenant_id":"other","role":"operator"}
    def token(overrides=None,headers=None,signer=key,alg="RS256"):
        return jwt.encode({**claims,**(overrides or {})},signer,algorithm=alg,headers={"kid":"qa","typ":"at+jwt",**(headers or {})})
    principal=verify.verify(token())
    assert principal["tenant_id"]=="tenant-a" and principal["role"]=="viewer" and principal["actor"].startswith("oidc:")
    for change in ({"iss":"https://wrong.invalid"},{"aud":"other"},{"sub":"other"},{"client_id":"other"},{"exp":now-100},{"exp":now+7200},{"iat":now+100},{"nbf":now+100}):
        assert verify.verify(token(change)) is None
    for headers in ({"typ":"JWT"},{"kid":"missing"},{"jku":"https://wrong.invalid/key"}):
        assert verify.verify(token(headers=headers)) is None
    assert verify.verify(token(signer=rsa.generate_private_key(public_exponent=65537,key_size=2048))) is None
    assert verify.verify(token(signer="x"*32,alg="HS256")) is None
    assert verify.verify("x"*8193) is None

def test_configuration_rejects_private_key_and_is_opt_in(tmp_path,monkeypatch,setup):
    _,cfg=setup
    monkeypatch.delenv("VERIOPS_OIDC_CONFIG_FILE",raising=False)
    assert configured_verifier() is None
    path=tmp_path/"oidc.json";path.write_text(json.dumps(cfg));path.chmod(0o600)
    monkeypatch.setenv("VERIOPS_OIDC_CONFIG_FILE",str(path))
    assert configured_verifier().issuer==cfg["issuer"]
    with pytest.raises(ValueError):
        OidcVerifier({**cfg,"keys":[{**cfg["keys"][0],"d":"private"}]})


def test_duplicate_identity_fields_are_rejected(tmp_path,monkeypatch,setup):
    import base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    key,cfg=setup
    verifier=OidcVerifier(cfg)
    now=int(time.time())
    claims={"iss":cfg["issuer"],"aud":cfg["audience"],"sub":"alice","iat":now,"exp":now+300,"client_id":"qa","jti":"qa"}
    enc=lambda raw:base64.urlsafe_b64encode(raw).rstrip(b"=")
    header=b'{"alg":"RS256","kid":"qa","typ":"at+jwt"}'
    payload=json.dumps(claims).encode()
    def signed(h,p):
        data=enc(h)+b"."+enc(p)
        return (data+b"."+enc(key.sign(data,padding.PKCS1v15(),hashes.SHA256()))).decode()
    assert verifier.verify(signed(header,payload)) is not None
    assert verifier.verify(signed(header,payload[:-1]+b',"sub":"alice"}')) is None
    assert verifier.verify(signed(header[:-1]+b',"kid":"qa"}',payload)) is None
    path=tmp_path/"oidc.json"
    path.write_text(json.dumps(cfg)[:-1]+',"issuer":"https://issuer.example.invalid/"}')
    path.chmod(0o600)
    monkeypatch.setenv("VERIOPS_OIDC_CONFIG_FILE",str(path))
    with pytest.raises(ValueError,match="Duplicate"):
        configured_verifier()
