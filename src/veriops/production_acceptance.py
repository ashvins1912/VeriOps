"""Offline release evidence verification; no production actions or self-certification."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from datetime import datetime,timezone

GATES={
    "exact_ci":"governance",
    "branch_protection":"governance",
    "sandbox_security":"security",
    "data_protection":"security",
    "identity_integration":"security",
    "semantic_analysis":"accuracy",
    "detector_holdout":"accuracy",
    "candidate_holdout":"accuracy",
    "capacity":"operations",
    "availability":"operations",
    "disaster_recovery":"operations",
    "observability":"operations",
}
REQUIRED_JOBS={"backend (3.11)","backend (3.12)","backend (3.13)","frontend","native-adapters","enterprise-qa","docker-local","process-tree-platforms (windows-latest)","process-tree-platforms (macos-latest)","release-acceptance","postgres-recovery-qa"}
SHA=re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
DIGEST=re.compile(r"[a-f0-9]{64}")
IDENT=re.compile(r"[A-Za-z0-9_.:-]{1,128}")
MAX_ARTIFACT=16*1024*1024

def _reject_duplicates(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError("Duplicate JSON key.")
        result[key]=value
    return result

def _invalid_constant(value):
    raise ValueError("Invalid JSON constant.")

def _decode(raw):
    return json.loads(raw,object_pairs_hook=_reject_duplicates,parse_constant=_invalid_constant)

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def _read(path,limit):
    path=Path(path)
    if path.is_symlink():raise ValueError("Symlink evidence refused.")
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>limit:raise ValueError("Evidence file is not regular or exceeds budget.")
        raw=stream.read(limit+1)
    if len(raw)>limit:raise ValueError("Evidence exceeds budget.")
    return raw

def _hex(value,pattern=DIGEST):
    return isinstance(value,str) and bool(pattern.fullmatch(value))

def _stamp(value):
    if not isinstance(value,str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",value):
        raise ValueError("UTC timestamps required.")
    return datetime.fromisoformat(value.replace("Z","+00:00"))

def _keys(raw):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    policy=_decode(raw)
    if not isinstance(policy,dict) or set(policy)!={"version","reviewers","max_age_days"} or policy["version"]!=1:
        raise ValueError("Invalid reviewer policy.")
    if type(policy["max_age_days"]) is not int or not 1<=policy["max_age_days"]<=30:raise ValueError("Invalid review lifetime.")
    entries=policy["reviewers"]
    if not isinstance(entries,list) or not 4<=len(entries)<=32:raise ValueError("Independent reviewer roles required.")
    keys={};fingerprints=set()
    for entry in entries:
        if not isinstance(entry,dict) or set(entry)!={"id","role","public_key_hex"}:raise ValueError("Invalid reviewer entry.")
        ident,role,pub=(entry[k] for k in ("id","role","public_key_hex"))
        if not isinstance(ident,str) or not IDENT.fullmatch(ident) or ident in keys or role not in set(GATES.values()) or not _hex(pub) or pub in fingerprints:
            raise ValueError("Invalid or duplicated reviewer identity/key.")
        keys[ident]=(role,Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)))
        fingerprints.add(pub)
    if {v[0] for v in keys.values()}!=set(GATES.values()):raise ValueError("Every independent reviewer role is required.")
    return keys,policy["max_age_days"]

def _ci_report(raw,revision):
    """Machine-check the governance reviewer's normalized, signed CI export."""
    report=_decode(raw)
    if not isinstance(report,dict) or set(report)!={"revision","candidate_sha","source_tree","push","pull_request","main"} or report["revision"]!=revision or not _hex(report["candidate_sha"],SHA) or not _hex(report["source_tree"],SHA):
        raise ValueError("CI export scope invalid.")
    run_ids=set()
    for event in ("push","pull_request","main"):
        record=report[event]
        expected=revision if event=="main" else report["candidate_sha"]
        if not isinstance(record,dict) or set(record)!={"sha","tree","run_ids","jobs"} or record["sha"]!=expected or record["tree"]!=report["source_tree"]:
            raise ValueError("CI export commit/tree mismatch.")
        ids=record["run_ids"]
        if not isinstance(ids,list) or not ids or any(type(v) is not int or v<=0 for v in ids) or len(set(ids))!=len(ids) or run_ids.intersection(ids):raise ValueError("Missing or reused workflow identifiers.")
        run_ids.update(ids)
        jobs=record["jobs"]
        if not isinstance(jobs,dict) or set(jobs)!=REQUIRED_JOBS or any(v!="success" for v in jobs.values()):
            raise ValueError("Required CI job absent or not successful.")

def _governance_report(raw):
    report=_decode(raw)
    fields={"branch","require_pull_request","strict_up_to_date","admin_bypass_disabled","force_push_disabled","deletion_disabled","required_checks"}
    if not isinstance(report,dict) or set(report)!=fields or report["branch"]!="main":
        raise ValueError("Invalid branch governance evidence.")
    if any(report[k] is not True for k in fields-{"branch","required_checks"}):
        raise ValueError("Required branch protections are not enforced.")
    checks=report["required_checks"]
    if not isinstance(checks,list) or not all(isinstance(v,str) for v in checks) or not {"release-acceptance","postgres-recovery-qa"}<=set(checks):
        raise ValueError("Missing required release checks.")


def verify(bundle,policy_path,policy_sha256,revision,image_digest,environment,now=None):
    """Verify externally issued Ed25519 reviews bound to the exact release."""
    from cryptography.exceptions import InvalidSignature
    if not _hex(policy_sha256) or not _hex(revision,SHA) or not _hex(image_digest) or not isinstance(environment,str) or not IDENT.fullmatch(environment):
        raise ValueError("Explicit policy, commit, image and environment required.")
    root=Path(bundle).absolute()
    if root.is_symlink() or not root.is_dir():raise ValueError("Evidence bundle directory required.")
    policy_raw=_read(policy_path,128*1024)
    if hashlib.sha256(policy_raw).hexdigest()!=policy_sha256:raise ValueError("Trusted reviewer policy digest mismatch.")
    keys,age=_keys(policy_raw)
    manifest=_decode(_read(root/"reviews.json",256*1024))
    if not isinstance(manifest,dict) or set(manifest)!={"version","reviews"} or manifest["version"]!=1 or not isinstance(manifest["reviews"],list) or len(manifest["reviews"])>len(GATES):
        raise ValueError("Invalid review manifest.")
    now=now or datetime.now(timezone.utc)
    status={gate:"missing" for gate in GATES}
    seen=set()
    for review in manifest["reviews"]:
        if not isinstance(review,dict) or set(review)!={"statement","signature"}:raise ValueError("Invalid review structure.")
        s=review["statement"]
        fields={"gate","reviewer","revision","image_sha256","environment","artifact_sha256","issued_at","expires_at","passed"}
        if not isinstance(s,dict) or set(s)!=fields:raise ValueError("Invalid signed statement.")
        gate,reviewer=s["gate"],s["reviewer"]
        if not isinstance(gate,str) or gate not in GATES or gate in seen:raise ValueError("Unknown or duplicate acceptance gate.")
        seen.add(gate)
        if not isinstance(reviewer,str) or reviewer not in keys or keys[reviewer][0]!=GATES[gate]:
            status[gate]="wrong_reviewer";continue
        if (s["revision"],s["image_sha256"],s["environment"])!=(revision,image_digest,environment):
            status[gate]="scope_mismatch";continue
        if not _hex(s["artifact_sha256"]) or s["passed"] is not True:
            status[gate]="not_passed";continue
        try:
            issued,expires=_stamp(s["issued_at"]),_stamp(s["expires_at"])
            if not issued<=now<expires or not 0<(expires-issued).total_seconds()<=age*86400:
                status[gate]="expired_or_future";continue
            sig=base64.b64decode(review["signature"],validate=True)
            if len(sig)!=64:raise ValueError("Invalid signature length.")
            keys[reviewer][1].verify(sig,canonical(s))
            raw=_read(root/(gate+".json"),MAX_ARTIFACT)
            if hashlib.sha256(raw).hexdigest()!=s["artifact_sha256"]:
                status[gate]="artifact_mismatch";continue
            if gate=="exact_ci":_ci_report(raw,revision)
            if gate=="branch_protection":_governance_report(raw)
            if gate in {"detector_holdout","candidate_holdout"}:
                report=_decode(raw)
                expected={"dataset_digest_matches","language_scope_matches"} if gate=="detector_holdout" else {"dataset_digest","positive_sample","negative_sample","top1_lower","safe_rejection_lower"}
                if gate=="candidate_holdout" and isinstance(report,dict) and report.get("policy_version")==2:
                    expected|={"top5_lower","mrr","ndcg_at_5","positive_abstention","incorrect_winner"}
                    if not _hex(report.get("policy_sha256")):
                        raise ValueError("Missing ranking policy digest.")
                if not isinstance(report,dict) or report.get("passed") is not True or not isinstance(report.get("gates"),dict) or set(report["gates"])!=expected or any(x is not True for x in report["gates"].values()) or not _hex(report.get("dataset_sha256")):
                    raise ValueError("Holdout did not pass.")
                if gate=="detector_holdout":
                    languages=report.get("by_language")
                    if not isinstance(languages,dict) or not languages or any(lang not in {"py","js","ts","java","sql"} for lang in languages):
                        raise ValueError("Missing holdout language results.")
                    for item in languages.values():
                        if not isinstance(item,dict) or not isinstance(item.get("gates"),dict) or set(item["gates"])!={"positives","negatives","precision","recall","coverage"} or any(v is not True for v in item["gates"].values()):
                            raise ValueError("Language holdout did not pass.")
            status[gate]="accepted"
        except (InvalidSignature,ValueError,TypeError,OSError):
            status[gate]="invalid_evidence"
    return {"passed":all(v=="accepted" for v in status.values()),"revision":revision,"image_sha256":image_digest,"environment":environment,"gates":status,
            "scope":"Verification of trusted, signed external review statements and artifact integrity. Does not perform security, load, identity or recovery testing, or certify reviewer independence."}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for field in ("bundle","policy","policy-sha256","revision","image-sha256","environment"):p.add_argument("--"+field,required=True)
    args=p.parse_args()
    try:result=verify(args.bundle,args.policy,args.policy_sha256,args.revision,args.image_sha256,args.environment)
    except (ValueError,OSError,TypeError,ImportError):
        print(json.dumps({"passed":False,"error":"Acceptance input or trust configuration invalid."}));return 1
    print(json.dumps(result,indent=2,sort_keys=True))
    return 0 if result["passed"] else 1

if __name__=="__main__":raise SystemExit(main())
