"""Revision-bound SHA-256 Merkle manifest, optional HMAC authentication."""
import hashlib
import hmac
import json
import os
import re
import subprocess
from .projects import git,revision
from .policy_engine import load_packs,gate_packs
from .blob_reader import tree_bytes,scoped_batch,BATCH_FILES,BATCH_BYTES

def digest(data):return hashlib.sha256(data).hexdigest()
def canonical(data):return json.dumps(data,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def merkle(leaves):
    nodes=[bytes.fromhex(x) for x in leaves] or [hashlib.sha256(b"empty").digest()]
    while len(nodes)>1:
        if len(nodes)%2:nodes.append(nodes[-1])
        nodes=[hashlib.sha256(b"\x01"+nodes[i]+nodes[i+1]).digest() for i in range(0,len(nodes),2)]
    return nodes[0].hex()
def manifest(root,ref=None,packs=None,patch=None):
    ref=ref or revision(root)
    if not re.fullmatch(r"[0-9a-f]{40}",ref):raise ValueError("Full commit SHA required.")
    leaves=[];total=0;omitted=0;batch=[];pending=0
    def flush():
        nonlocal pending
        for (mode,path),data in scoped_batch(root,ref,batch):
            leaves.append(digest(b"\x00"+mode+b"\0"+path+b"\0"+hashlib.sha256(data).digest()))
        batch.clear();pending=0
    for row in tree_bytes(root,ref).split(b"\0"):
        if not row:continue
        meta,path=row.split(b"\t",1);mode,kind,sha,size=meta.split()
        if kind!=b"blob" or int(size)>262144 or len(leaves)+len(batch)>=1500 or total+int(size)>20*1024*1024:
            omitted+=1;continue
        length=int(size)
        if batch and (len(batch)>=BATCH_FILES or pending+length>BATCH_BYTES):flush()
        batch.append(((mode,path),sha.decode(),length));pending+=length;total+=length
    flush()
    rules=load_packs(gate_packs(packs))
    result={"version":1,"revision":ref,"tree_merkle_sha256":merkle(leaves),"blobs_hashed":len(leaves),"omitted":omitted,"complete":omitted==0,"policy_packs":list(dict.fromkeys(r["pack"] for r in rules)),"policy_sha256":digest(canonical(rules)),"patch_sha256":digest(patch) if patch is not None else None}
    result["manifest_sha256"]=digest(canonical(result))
    key=os.environ.get("VERIOPS_PROVENANCE_HMAC_KEY")
    if key:
        if len(key)<32:raise ValueError("Provenance HMAC key must have at least 32 characters.")
        result["hmac_sha256"]=hmac.new(key.encode(),canonical(result),hashlib.sha256).hexdigest()
    return result
def verify(root,claimed,patch=None):
    if not isinstance(claimed,dict):return False
    try:
        expected=manifest(root,claimed["revision"],claimed["policy_packs"],patch)
        return hmac.compare_digest(canonical(expected),canonical(claimed))
    except (KeyError,ValueError,OSError,subprocess.SubprocessError,TypeError):return False
