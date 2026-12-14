"""Optional advisory cache of redacted semantic graphs, never source or ASTs."""
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
from contextlib import closing
from . import semantic_index
from .projects import git,revision
from .security import redact_data

MAX_ENTRIES=8
MAX_PAYLOAD=2*1024*1024

class SemanticCache:
    def __init__(self,directory):
        self.directory=Path(directory).absolute()
        self.path=self.directory/"semantic-index.sqlite3"
        self.hits=0;self.misses=0

    def _connect(self):
        if self.directory.is_symlink():raise ValueError("Unsafe semantic cache directory.")
        self.directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        info=self.directory.stat()
        if not stat.S_ISDIR(info.st_mode) or (os.name=="posix" and (info.st_uid!=os.getuid() or info.st_mode&0o077)):
            raise ValueError("Semantic cache directory must be private.")
        for path in (self.path,Path(str(self.path)+"-journal"),Path(str(self.path)+"-wal"),Path(str(self.path)+"-shm")):
            if path.is_symlink() or (path.exists() and not path.is_file()):raise ValueError("Unsafe semantic cache file.")
        fd=os.open(self.path,os.O_CREAT|os.O_RDWR|getattr(os,"O_NOFOLLOW",0),0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (os.name=="posix" and (info.st_uid!=os.getuid() or info.st_mode&0o077)):
                raise ValueError("Semantic cache file must be private.")
        finally:os.close(fd)
        conn=sqlite3.connect(self.path,timeout=2)
        try:
            conn.execute("CREATE TABLE IF NOT EXISTS graphs (key TEXT PRIMARY KEY, payload BLOB NOT NULL, digest TEXT NOT NULL, accessed INTEGER NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS compiler_files (key TEXT PRIMARY KEY, payload BLOB NOT NULL, digest TEXT NOT NULL, accessed INTEGER NOT NULL)")
            return conn
        except BaseException:
            conn.close();raise

    def compiler_get(self,key):
        try:
            with closing(self._connect()) as conn,conn:
                row=conn.execute("SELECT payload,digest FROM compiler_files WHERE key=? AND length(payload)<=65536",(key,)).fetchone()
                if row and hashlib.sha256(row[0]).hexdigest()==row[1]:
                    value=json.loads(row[0])
                    if isinstance(value,dict) and set(value)=={"symbols","imports","qualified_types"} and all(isinstance(v,list) and all(isinstance(x,dict) and "file" not in x for x in v) for v in value.values()):
                        conn.execute("UPDATE compiler_files SET accessed=COALESCE((SELECT max(accessed)+1 FROM compiler_files),1) WHERE key=?",(key,))
                        return value
                conn.execute("DELETE FROM compiler_files WHERE key=?",(key,))
        except (sqlite3.Error,ValueError,TypeError,OSError):pass
        return None

    def compiler_put(self,key,value):
        raw=json.dumps(value,sort_keys=True,separators=(",",":")).encode()
        if len(raw)>65536:return
        try:
            with closing(self._connect()) as conn,conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("INSERT OR REPLACE INTO compiler_files VALUES(?,?,?,COALESCE((SELECT max(accessed)+1 FROM compiler_files),1))",(key,raw,hashlib.sha256(raw).hexdigest()))
                conn.execute("DELETE FROM compiler_files WHERE key IN (SELECT key FROM compiler_files ORDER BY accessed DESC,key LIMIT -1 OFFSET 512)")
        except (sqlite3.Error,ValueError,TypeError,OSError):pass

    def index(self,root,ref=None):
        root=Path(root).resolve()
        if self.directory.resolve().is_relative_to(root):raise ValueError("Cache must be outside the analyzed repository.")
        ref=ref or revision(root)
        if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",ref) or git(root,"cat-file","-t",ref).strip()!=b"commit":
            raise ValueError("Committed revision required.")
        # Optional external compiler toolchains have independent version and
        # configuration identities. Do not reuse cached graphs in that mode.
        if os.environ.get("VERIOPS_JAVA_PARSER")=="1" or os.environ.get("VERIOPS_TYPESCRIPT_MODULE"):
            self.misses+=1
            return semantic_index.index(root,ref,compiler_cache=self)
        # Graphs depend on the analyzer and its committed-source inputs.
        modules=("semantic_index.py","tracked.py","blob_reader.py","analysis_context.py","projects.py","security.py")
        version=hashlib.sha256()
        for name in modules:
            version.update(name.encode("ascii")+b"\0")
            version.update(hashlib.sha256(Path(__file__).with_name(name).read_bytes()).digest())
        version=version.hexdigest()
        key=hashlib.sha256(json.dumps([str(root),ref,version,sys.version_info[:3]],separators=(",",":")).encode()).hexdigest()
        try:
            with closing(self._connect()) as conn,conn:
                row=conn.execute("SELECT payload,digest FROM graphs WHERE key=? AND length(payload)<=?",(key,MAX_PAYLOAD)).fetchone()
                if row:
                    raw,digest=row
                    if isinstance(raw,bytes) and hashlib.sha256(raw).hexdigest()==digest:
                        result=json.loads(raw)
                        if isinstance(result,dict) and result.get("revision")==ref and isinstance(result.get("imports"),list):
                            conn.execute("UPDATE graphs SET accessed=COALESCE((SELECT max(accessed)+1 FROM graphs),1) WHERE key=?",(key,))
                            self.hits+=1
                            return redact_data(result)
                conn.execute("DELETE FROM graphs WHERE key=?",(key,))
        except (sqlite3.Error,ValueError,TypeError,OSError):
            # Advisory cache failures never replace a fresh analysis.
            self.misses+=1
            return semantic_index.index(root,ref)
        self.misses+=1
        result=semantic_index.index(root,ref)
        raw=json.dumps(redact_data(result),sort_keys=True,separators=(",",":")).encode()
        if len(raw)<=MAX_PAYLOAD:
            try:
                with closing(self._connect()) as conn,conn:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute("INSERT OR REPLACE INTO graphs(key,payload,digest,accessed) VALUES(?,?,?,COALESCE((SELECT max(accessed)+1 FROM graphs),1))",(key,raw,hashlib.sha256(raw).hexdigest()))
                    conn.execute("DELETE FROM graphs WHERE key IN (SELECT key FROM graphs ORDER BY accessed DESC,key LIMIT -1 OFFSET ?)",(MAX_ENTRIES,))
            except (sqlite3.Error,ValueError,TypeError,OSError):pass
        return result
