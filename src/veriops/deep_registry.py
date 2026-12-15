"""Explicit private workstation knowledge registry. No automatic remote discovery."""
import os
from pathlib import Path
from .deep_system import verify_snapshot, MAX_REPORT, VERSION
from .deep_ingest import PROJECT,SHA
from .production_acceptance import canonical,_decode,_read

class KnowledgeRegistry:
    def __init__(self,root):
        root=Path(root)
        if root.is_symlink():raise ValueError("Registry symlink refused.")
        root.mkdir(parents=True,exist_ok=True,mode=0o700)
        if not root.is_dir() or root.is_symlink():raise ValueError("Private registry directory required.")
        if os.name=="posix" and root.stat().st_mode&0o077:raise ValueError("Knowledge registry must be private (0700).")
        self.root=root.resolve()
    def path(self,project,revision):
        if type(project) is not str or not PROJECT.fullmatch(project) or type(revision) is not str or not SHA.fullmatch(revision):raise ValueError("Invalid snapshot identity.")
        path=self.root/(project+"--"+revision+"--"+VERSION+".json")
        if path.is_symlink():raise ValueError("Snapshot symlink refused.")
        return path
    def put(self,snapshot):
        verify_snapshot(snapshot)
        path=self.path(snapshot["project"],snapshot["revision"])
        raw=canonical(snapshot)
        if len(raw)>MAX_REPORT:raise ValueError("Snapshot exceeds budget.")
        # No replacement of an existing snapshot; atomic publish via hard link.
        import tempfile
        fd,temp=tempfile.mkstemp(prefix=".snapshot-",dir=self.root)
        try:
            with os.fdopen(fd,"wb") as f:
                f.write(raw);f.flush();os.fsync(f.fileno())
            try:os.link(temp,path,follow_symlinks=False)
            except FileExistsError:
                existing=self.get(snapshot["project"],snapshot["revision"])
                if existing["snapshot_sha256"]!=snapshot["snapshot_sha256"]:raise ValueError("Different graph for immutable registry key; use separate reviewed registry.")
        finally:os.unlink(temp)
        return path
    def get(self,project,revision):
        path=self.path(project,revision)
        try:snapshot=_decode(_read(path,MAX_REPORT))
        except (TypeError,UnicodeError,RecursionError) as exc:raise ValueError("Invalid stored graph.") from exc
        verify_snapshot(snapshot)
        if snapshot["project"]!=project or snapshot["revision"]!=revision:raise ValueError("Snapshot registry identity mismatch.")
        return snapshot
