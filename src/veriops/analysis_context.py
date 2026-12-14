"""Request-local, revision-bound committed blob reuse; no persistent source cache."""
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
import re
import ast
import hashlib

_current=ContextVar("analysis_context",default=None)
class AnalysisContext:
    def __init__(self,root,ref):
        if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",ref):raise ValueError("Full committed revision required.")
        self.root=Path(root).resolve()
        self.ref=ref
        self.blobs={}
        self.payload_bytes=0
        self.tree=None
        self.tree_index=None
        self.asts={}
        self.ast_nodes=0
        self.stats={"tree_reads":0,"tree_reuses":0,"blob_batches":0,"blobs_read":0,"blobs_reused":0,"ast_parses":0,"ast_reuses":0,"tree_index_builds":0,"tree_index_reuses":0}
    def matches(self,root,ref):
        return self.root==Path(root).resolve() and self.ref==ref
    def read_tree(self,read):
        if self.tree is not None:
            self.stats["tree_reuses"]+=1
            return self.tree
        tree=read();self.stats["tree_reads"]+=1
        if len(tree)<=4*1024*1024:self.tree=tree
        return tree
    def read_blobs(self,root,entries,read):
        # Deduplicate identical committed objects even within the first batch.
        # Keep the first path only for the underlying read; results retain all paths.
        if self.root != Path(root).resolve():
            raise ValueError("Blob read outside analysis root.")
        entries=list(entries)
        missing=[]
        seen=set(self.blobs)
        for entry in entries:
            key=(entry[1],entry[2])
            if key not in seen:
                missing.append(entry)
                seen.add(key)
        fresh={}
        if missing:
            data=list(read(root,missing))
            if len(data)!=len(missing):
                raise ValueError("Incomplete committed blob batch.")
            # Validate the complete response before caching any bytes.
            for (path,sha,size),(returned,value) in zip(missing,data):
                if returned!=path or not isinstance(value,bytes) or len(value)!=size:
                    raise ValueError("Committed blob batch identity mismatch.")
                algorithm="sha1" if len(sha)==40 else "sha256"
                digest=hashlib.new(algorithm,b"blob "+str(size).encode("ascii")+b"\0"+value).hexdigest()
                if digest!=sha:
                    raise ValueError("Committed blob content digest mismatch.")
            self.stats["blob_batches"]+=1
            self.stats["blobs_read"]+=len(missing)
            for (_,sha,size),(_,value) in zip(missing,data):
                key=(sha,size);fresh[key]=value
        result=[]
        for path,sha,size in entries:
            key=(sha,size)
            if key in self.blobs:
                value=self.blobs[key]
                self.stats["blobs_reused"]+=1
            else:
                value=fresh[key]
                if len(self.blobs)<1500 and self.payload_bytes+len(value)<=20*1024*1024:
                    self.blobs[key]=value;self.payload_bytes+=len(value)
            result.append((path,value))
        return result

def parse_source(source):
    """Read-only AST reuse, confined to a single analysis scope."""
    ctx=_current.get()
    if ctx is None:return ast.parse(source)
    key=hashlib.sha256(source.encode("utf-8")).hexdigest()
    if key in ctx.asts:
        ctx.stats["ast_reuses"]+=1
        return ctx.asts[key]
    tree=ast.parse(source)
    ctx.stats["ast_parses"]+=1
    if len(ctx.asts)<1500:
        count=sum(1 for _ in ast.walk(tree))
        if ctx.ast_nodes+count<=100000:
            ctx.asts[key]=tree;ctx.ast_nodes+=count
    return tree

def current(root,ref):
    ctx=_current.get()
    return ctx if ctx is not None and ctx.matches(root,ref) else None

@contextmanager
def analysis_scope(root,ref):
    existing=current(root,ref)
    if existing is not None:
        yield existing
        return
    ctx=AnalysisContext(root,ref)
    token=_current.set(ctx)
    try:
        yield ctx
    finally:
        ctx.blobs.clear();ctx.tree=None;ctx.tree_index=None;ctx.payload_bytes=0;ctx.asts.clear();ctx.ast_nodes=0
        _current.reset(token)
