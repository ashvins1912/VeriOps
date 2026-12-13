"""Optional fail-closed local API role authentication."""
import hmac
import os

class AccessPolicy:
    def __init__(self,tokens=None):
        self.tokens=dict(tokens or {})
        if self.tokens and (set(self.tokens)-{"viewer","operator"} or any(not isinstance(v,str) or len(v)<32 or not v.isascii() or any(c.isspace() for c in v) for v in self.tokens.values()) or len(set(self.tokens.values()))!=len(self.tokens)):
            raise ValueError("Role tokens must be distinct ASCII strings of at least 32 characters.")
    @classmethod
    def from_env(cls):
        return cls({role:os.environ[name] for role,name in {"viewer":"VERIOPS_VIEWER_TOKEN","operator":"VERIOPS_OPERATOR_TOKEN"}.items() if os.environ.get(name)})
    def role(self,authorization):
        if not self.tokens:
            return "operator"
        if not authorization or not authorization.startswith("Bearer "):
            return None
        supplied=authorization[7:]
        if not supplied.isascii() or len(supplied)>4096:
            return None
        return next((role for role,token in self.tokens.items() if hmac.compare_digest(supplied,token)),None)
    @staticmethod
    def permits(role,action):
        return role=="operator" and action in {"read","run"} or role=="viewer" and action=="read"
