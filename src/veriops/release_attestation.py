"""Deterministic redacted evidence export, not a release approval or self-signature."""
import hashlib
import re
from .production_acceptance import canonical
from .security import redact_data

def build(revision,observed_at,reports):
    from .production_acceptance import _stamp
    if not isinstance(revision,str) or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",revision):raise ValueError("Immutable commit required.")
    _stamp(observed_at)
    if not isinstance(reports,dict) or not 1<=len(reports)<=32:raise ValueError("Bounded evidence reports required.")
    manifest={}
    for name,report in sorted(reports.items()):
        if not isinstance(name,str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}",name):raise ValueError("Invalid report identifier.")
        if not isinstance(report,dict) or report.get("revision")!=revision:raise ValueError("Report revision mismatch.")
        clean=redact_data(report)
        raw=canonical(clean)
        if len(raw)>4*1024*1024:raise ValueError("Evidence exceeds per-report budget.")
        manifest[name]={"sha256":hashlib.sha256(raw).hexdigest(),"bytes":len(raw)}
    payload={"version":1,"revision":revision,"observed_at":observed_at,"reports":manifest,"production_approved":False,"scope":"Evidence manifest; independent signature and acceptance gates required."}
    digest=hashlib.sha256(canonical(payload)).hexdigest()
    markdown=["# VeriOps evidence manifest","",f"Revision: {revision}",f"Observed at: {observed_at}",f"Manifest SHA-256: {digest}","","| Report | SHA-256 | Bytes |","|---|---|---:|"]
    for name,item in manifest.items():markdown.append(f"| {name} | {item['sha256']} | {item['bytes']} |")
    markdown.extend(["","This manifest is not a release approval. The report digests cover canonical redacted report bytes."])
    return {"manifest":payload,"sha256":digest,"markdown":"\n".join(markdown)+"\n"}

def verify_signature(manifest,signature,public_key):
    """Verify a detached Ed25519 signature from an externally trusted key."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not isinstance(signature,bytes) or len(signature)!=64 or not isinstance(public_key,bytes) or len(public_key)!=32:return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature,canonical(manifest))
        return True
    except (InvalidSignature,ValueError,TypeError):return False


def verify_bundle(manifest,manifest_sha256,reports,*,signature=None,public_key=None):
    """Recompute report identity and optionally verify a trusted detached signature.

    Integrity is not completeness, truth, or production approval. In particular,
    an unsigned evidence manifest is never represented as a signed acceptance.
    """
    if not isinstance(manifest,dict) or not isinstance(manifest_sha256,str) or not re.fullmatch(r"[a-f0-9]{64}",manifest_sha256):
        raise ValueError("Invalid manifest envelope.")
    if not isinstance(reports,dict) or any(not isinstance(k,str) for k in reports):
        raise ValueError("Invalid report collection.")
    # Verify the exported objects as-is, not an altered object that merely
    # redacts to the same bytes. This also refuses accidental raw secrets.
    if redact_data(reports)!=reports:raise ValueError("Unredacted report refused.")
    expected=build(manifest.get("revision"),manifest.get("observed_at"),reports)
    if canonical(expected["manifest"])!=canonical(manifest) or expected["sha256"]!=manifest_sha256:
        raise ValueError("Manifest or report integrity mismatch.")
    signed=signature is not None or public_key is not None
    if signed and not verify_signature(manifest,signature,public_key):
        raise ValueError("Detached signature verification failed.")
    return {"revision":manifest["revision"],"integrity_verified":True,"signature_verified":signed,"production_approved":False,"report_count":len(reports)}
