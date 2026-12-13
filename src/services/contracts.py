from dataclasses import dataclass

@dataclass(frozen=True)
class Principal:
    """Identity provided by a trusted, upstream authentication adapter."""
    tenant_id: str
    user_id: str

# Decorators declare audit inventory; they do not expose an HTTP server.
def route(method, path):
    def decorate(fn):
        return fn
    return decorate

def consumer(topic):
    def decorate(fn):
        return fn
    return decorate
