"""Bounded committed-blob inventory shared by supplementary analyzers."""
from pathlib import PurePosixPath
from .projects import git,revision,EXCLUDED

def tracked(root,ref=None,select=None):
    ref=ref or revision(root)
    items=[];skipped=0;total=0
    for row in git(root,"ls-tree","-r","-l","-z",ref).split(b"\0"):
        if not row: continue
        meta,raw=row.split(b"\t",1)
        mode,kind,sha,size=meta.decode().split()
        path=raw.decode("utf-8",errors="replace")
        if mode not in {"100644","100755"} or kind!="blob" or set(PurePosixPath(path).parts)&EXCLUDED or (select and not select(path)):
            continue
        if int(size)>262144 or len(items)>=1500 or total+int(size)>20*1024*1024:
            skipped+=1;continue
        data=git(root,"cat-file","blob",sha)
        if b"\0" in data:
            skipped+=1;continue
        total+=len(data)
        items.append((path,data.decode("utf-8",errors="replace")))
    return ref,items,skipped
