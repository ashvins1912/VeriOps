"""Validate a bounded, exact-revision evidence bundle; never attest its authenticity.

An independent reviewer must verify the artifact contents, owners and approvals.
A structurally valid manifest is not a production certification.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

GATES=("ci","governance","dependency_resilience","supply_chain","security",
       "accuracy","performance","capacity","recovery","operations")
SHA=re.compile(r"[a-f0-9]{40}")
DIGEST=re.compile(r"[a-f0-9]{64}")
MAX_ARTIFACT=32*1024*1024

def validate(root, revision):
    root=Path(root).resolve()
    if not SHA.fullmatch(revision):
        raise ValueError("Full GitHub commit SHA required.")
    def read(name, limit):
        if not isinstance(name,str) or not name or Path(name).is_absolute():
            raise ValueError("Invalid evidence path.")
        rel=Path(name)
        if ".." in rel.parts or len(rel.parts)>8:
            raise ValueError("Invalid evidence path.")
        path=root
        for part in rel.parts:
            path=path/part
            if path.is_symlink():
                raise ValueError("Symlink evidence forbidden.")
        if not path.is_file() or not path.resolve().is_relative_to(root):
            raise ValueError("Evidence file missing or outside bundle.")
        with path.open("rb") as stream:
            data=stream.read(limit+1)
        if not data or len(data)>limit:
            raise ValueError("Invalid evidence size.")
        return data
    manifest=json.loads(read("manifest.json",128*1024))
    if not isinstance(manifest,dict) or manifest.get("revision")!=revision:
        raise ValueError("Evidence revision mismatch.")
    gates=manifest.get("gates")
    if not isinstance(gates,dict) or set(gates)!=set(GATES):
        raise ValueError("Incomplete or unexpected gate set.")
    used=set()
    for name in GATES:
        gate=gates[name]
        if not isinstance(gate,dict) or gate.get("status")!="passed":
            raise ValueError(f"{name}: missing passing evidence.")
        owner=gate.get("reviewer")
        if not isinstance(owner,str) or not 1<=len(owner.strip())<=128:
            raise ValueError(f"{name}: reviewer required.")
        artifact=gate.get("artifact")
        digest=gate.get("sha256")
        if not isinstance(digest,str) or not DIGEST.fullmatch(digest):
            raise ValueError(f"{name}: SHA-256 required.")
        data=read(artifact,MAX_ARTIFACT)
        canonical=(root/artifact).resolve()
        if canonical in used or canonical==root/"manifest.json":
            raise ValueError("Distinct gate artifacts required.")
        used.add(canonical)
        if hashlib.sha256(data).hexdigest()!=digest:
            raise ValueError(f"{name}: artifact digest mismatch.")
    return {"revision":revision,"structural_gates":len(GATES),
            "bundle_integrity":"passed","production_certified":False,
            "scope":"Integrity and completeness only; independent review of evidence and provenance required."}

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle")
    parser.add_argument("--revision",required=True)
    args=parser.parse_args()
    try:
        print(json.dumps(validate(args.bundle,args.revision),indent=2))
    except (ValueError,OSError,TypeError) as exc:
        parser.exit(1,f"Architecture acceptance blocked: {exc}\n")
