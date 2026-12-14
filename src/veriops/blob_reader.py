"""Bounded batched committed-blob reads. No source cache on disk."""
import os
import hashlib
import re
import subprocess
from pathlib import PurePosixPath

MAX_FILES=1500
MAX_FILE=262144
MAX_BYTES=20*1024*1024
BATCH_FILES=64
BATCH_BYTES=4*1024*1024

def read_batch(root,entries):
    if not entries:return []
    if any(not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",sha) or not 0<=size<=MAX_FILE for _,sha,size in entries):
        raise ValueError("Invalid committed blob metadata.")
    if len(entries)>BATCH_FILES or sum(e[2] for e in entries)>BATCH_BYTES:
        raise ValueError("Blob batch exceeds budget.")
    # Only Git-generated object IDs enter stdin. No file paths or shell parsing.
    raw=subprocess.run(["git","-C",str(root),"cat-file","--batch"],input=("".join(sha+"\n" for _,sha,_ in entries)).encode("ascii"),check=True,capture_output=True,timeout=30,env={**os.environ,"GIT_OPTIONAL_LOCKS":"0","GIT_NO_LAZY_FETCH":"1","GIT_NO_REPLACE_OBJECTS":"1"}).stdout
    offset=0;result=[]
    for path,sha,size in entries:
        end=raw.find(b"\n",offset)
        if end<0 or raw[offset:end]!=f"{sha} blob {size}".encode("ascii"):
            raise ValueError("Committed blob batch response mismatch.")
        start=end+1;stop=start+size
        if stop>=len(raw) or raw[stop:stop+1]!=b"\n":
            raise ValueError("Truncated committed blob response.")
        data=raw[start:stop]
        algorithm="sha1" if len(sha)==40 else "sha256"
        digest=hashlib.new(algorithm,b"blob "+str(size).encode("ascii")+b"\0"+data).hexdigest()
        if digest!=sha:raise ValueError("Committed blob content digest mismatch.")
        result.append((path,data));offset=stop+1
    if offset!=len(raw):raise ValueError("Unexpected committed blob data.")
    return result

def tree_bytes(root,ref):
    from .projects import git
    from .analysis_context import current
    ctx=current(root,ref)
    read=lambda:git(root,"ls-tree","-r","-l","-z",ref)
    return ctx.read_tree(read) if ctx else read()

def _parse_tree(raw):
    for row in raw.split(b"\0"):
        if not row:
            continue
        meta,path=row.split(b"\t",1)
        mode,kind,sha,size=meta.split()
        yield mode,kind,sha,size,path

def tree_entries(root,ref):
    """Share immutable metadata; larger trees remain uncached, not truncated."""
    from .analysis_context import current
    ctx=current(root,ref)
    raw=tree_bytes(root,ref)
    if ctx is None:
        return _parse_tree(raw)
    if ctx.tree_index is not None:
        ctx.stats["tree_index_reuses"]+=1
        return iter(ctx.tree_index)
    ctx.stats["tree_index_builds"]+=1
    if len(raw)<=4*1024*1024 and raw.count(b"\0")<=4096:
        ctx.tree_index=tuple(_parse_tree(raw))
        return iter(ctx.tree_index)
    return _parse_tree(raw)

def scoped_batch(root,ref,entries):
    from .analysis_context import current
    ctx=current(root,ref)
    return ctx.read_blobs(root,entries,read_batch) if ctx else read_batch(root,entries)

def read_sources(root,ref,select,excluded):
    from .projects import git
    items=[];skipped=total=0
    batch=[];pending=0
    def flush():
        nonlocal skipped,total,pending
        for path,data in scoped_batch(root,ref,batch):
            if b"\0" in data:
                skipped+=1;continue
            if len(items)>=MAX_FILES or total+len(data)>MAX_BYTES:
                skipped+=1;continue
            items.append((path,data.decode("utf-8",errors="replace")));total+=len(data)
        batch.clear();pending=0
    for mode,kind,sha,size,raw in tree_entries(root,ref):
        path=raw.decode("utf-8",errors="replace")
        if mode not in {b"100644",b"100755"} or kind!=b"blob" or set(PurePosixPath(path).parts)&excluded or not select(path):
            continue
        length=int(size)
        if length>MAX_FILE:
            skipped+=1;continue
        if batch and (len(batch)>=BATCH_FILES or pending+length>BATCH_BYTES or len(items)+len(batch)>=MAX_FILES or total+pending+length>MAX_BYTES):
            flush()
        if len(items)>=MAX_FILES or total+length>MAX_BYTES:
            skipped+=1;continue
        batch.append((path,sha.decode('ascii'),length));pending+=length
    flush()
    return items,skipped
