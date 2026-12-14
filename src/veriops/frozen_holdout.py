"""Verify externally reviewed frozen labels before executing existing detectors.

A valid reviewer signature authenticates an assertion, not independence itself.
Never generate labels or report production accuracy from synthetic controls.
"""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .production_acceptance import _read,_decode,canonical
from .accuracy_benchmark import external_benchmark
from .holdout_acceptance import check
from .assurance_models import digest

def evaluate(dataset,policy_path,statement,signature,*,trusted_key,expected_reviewer,detector_revision):
    if type(detector_revision) is not str or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",detector_revision):raise ValueError("Detector revision required.")
    if type(expected_reviewer) is not str or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,96}",expected_reviewer):raise ValueError("Trusted reviewer required.")
    if type(trusted_key) is not bytes or len(trusted_key)!=32 or type(signature) is not bytes or len(signature)!=64:raise ValueError("Signature material required.")
    raw=_read(dataset,4*1024*1024);policy_bytes=_read(policy_path,16384)
    policy=_decode(policy_bytes)
    expected={"version":1,"reviewer":expected_reviewer,"detector_revision":detector_revision,
              "dataset_sha256":sha256(raw).hexdigest(),"policy_sha256":sha256(policy_bytes).hexdigest(),
              "label_origin":"independently_supplied"}
    if type(statement) is not dict or type(statement.get("version")) is not int or statement!=expected:
        raise ValueError("Frozen holdout review binding mismatch.")
    if type(policy) is not dict or policy.get("version")!=2 or policy.get("dataset_sha256")!=expected["dataset_sha256"]:
        raise ValueError("Strict frozen rule-language policy required.")
    try:Ed25519PublicKey.from_public_bytes(trusted_key).verify(signature,b"VeriOps/frozen-holdout/v1\x00"+canonical(expected))
    except (InvalidSignature,ValueError) as exc:raise ValueError("Invalid holdout reviewer signature.") from exc
    # Reuse the existing detector implementation with exactly the bytes verified
    # above, not a mutable path reopened after verification.
    with TemporaryDirectory(prefix="veriops-holdout-") as tmp:
        frozen=Path(tmp)/"dataset.json";frozen.write_bytes(raw)
        measured=external_benchmark(frozen)
    metrics=check(measured,policy)
    body={"schema_version":1,"detector_revision":detector_revision,"dataset_sha256":expected["dataset_sha256"],
          "policy_sha256":expected["policy_sha256"],"review_statement_sha256":digest(expected),
          "review_signature_verified":True,"independence_established_by_veriops":False,
          "detector_revision_attested_by_runner":False,"metrics":metrics,"production_approved":False,
          "coverage":"Operator-pinned detector revision; independent runner must bind installed detector bytes. Reviewer signature alone does not prove corpus independence, representativeness or label correctness."}
    return {**body,"artifact_sha256":digest(body)}
