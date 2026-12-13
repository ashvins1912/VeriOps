"""Request-local, revision-bound committed blob reuse; no persistent source cache."""
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
import re

_current=ContextVar("analysis_context",default=None)
class AnalysisContext:
    def __init__(self,root,ref):
        if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",ref):raise ValueError("Full committed revision required.")
        self.root=Path(root).resolve()
        self.ref=ref
        self.blobs={}
        self.payload_bytes=0
        self.tree=None
        self.stats={"tree_reads":0,"tree_reuses":0,"blob_batches":0,"blobs_read":0,"blobs_reused":0}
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
        missing=[entry for entry in entries if (entry[1],entry[2]) not in self.blobs]
        fresh={}
        if missing:
            data=read(root,missing)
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

def current(root,ref):
    ctx=_current.get()
    return ctx if ctx is not None and ctx.matches(root,ref) else None

@contextmanager
def analysis_scope(root,ref):
    ctx=AnalysisContext(root,ref)
    token=_current.set(ctx)
    try:
        yield ctx
    finally:
        ctx.blobs.clear();ctx.tree=None;ctx.payload_bytes=0
        _current.reset(token)
