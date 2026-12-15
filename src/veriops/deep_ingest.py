"""Bounded read-only input for DeepSystemAnalyzer. Archives are never extracted."""
import hashlib
import os
import re
import stat
import tarfile
import zipfile
from pathlib import Path, PurePosixPath
from .production_acceptance import canonical
from .projects import EXCLUDED, git, revision
from .analysis_context import analysis_scope
from .tracked import tracked

MAX_FILES=1500
MAX_FILE=262144
MAX_BYTES=20*1024*1024
MAX_ENTRIES=10000
LANGUAGES={".py":"python",".js":"javascript",".jsx":"javascript",".mjs":"javascript",".cjs":"javascript",".ts":"typescript",".tsx":"tsx",".go":"go",".java":"java",".html":"html",".css":"css",".scss":"scss",".sql":"sql",".yaml":"yaml",".yml":"yaml",".json":"json",".proto":"protobuf",".graphql":"graphql",".gql":"graphql",".prisma":"prisma"}
# Recognized formats are not a claim of parser or semantic support.
LANGUAGES.update({".kt":"kotlin",".kts":"kotlin",".cs":"csharp",".rs":"rust",".c":"c",".h":"c-header",".cpp":"cpp",".cc":"cpp",".cxx":"cpp",".hpp":"cpp",".php":"php",".rb":"ruby",".swift":"swift",".dart":"dart",".sh":"bash",".bash":"bash",".ps1":"powershell",".scala":"scala",".groovy":"groovy",".r":"r",".lua":"lua",".pl":"perl",".pm":"perl",".xml":"xml",".toml":"toml",".jsonc":"jsonc",".less":"less",".vue":"vue",".svelte":"svelte",".hcl":"hcl",".tfvars":"hcl",".ex":"elixir",".exs":"elixir",".erl":"erlang",".hs":"haskell",".fs":"fsharp",".fsx":"fsharp",".clj":"clojure",".zig":"zig",".sol":"solidity",".m":"objective-c",".mm":"objective-cpp"})
SHA=re.compile(r"[a-f0-9]{40}|[a-f0-9]{64}")
PROJECT=re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")

def checked_path(name):
    if (type(name) is not str or not name or len(name)>1024 or "\\" in name
        or any(ord(c)<32 for c in name) or any(p in {"",".",".."} for p in name.split("/"))
        or ":" in name):
        raise ValueError("Unsafe source path.")
    return name

def language(path):
    p=PurePosixPath(path)
    if set(p.parts)&EXCLUDED:return None
    # Never read real dotenv files, key stores or hidden credential/config dirs.
    if any(part.startswith(".") for part in p.parts[:-1]):return None
    if p.name in {".env.example",".env.sample",".env.template"}:return "env-schema"
    if p.name.startswith(".") or any(part in {"secrets","credentials",".ssh"} for part in p.parts):return None
    if p.name.lower() in {"dockerfile","nginx.conf","application.properties"} or p.name.lower().startswith(("dockerfile.","application-")) and p.suffix.lower()==".properties":return "configuration"
    if p.suffix.lower() in {".tf",".conf",".properties"}:return "configuration"
    return LANGUAGES.get(p.suffix.lower())

def _read_regular(path,limit):
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>limit:raise ValueError("Source is not regular or exceeds budget.")
        value=f.read(limit+1)
    if len(value)>limit:raise ValueError("Source exceeds budget.")
    return value

def _collect(rows):
    items=[]; seen=set(); skipped=0; total=0; entries=0
    for name,size,read in rows:
        entries+=1
        if entries>MAX_ENTRIES:raise ValueError("Input entry budget exceeded.")
        name=checked_path(name)
        # Reject collisions even on case-insensitive deployment filesystems.
        key=name.casefold()
        if key in seen:raise ValueError("Duplicate source path.")
        seen.add(key)
        if language(name) is None:
            skipped+=1;continue
        if size>MAX_FILE or len(items)>=MAX_FILES or total+size>MAX_BYTES:
            skipped+=1;continue
        data=read()
        if len(data)!=size:raise ValueError("Source size changed or archive entry is invalid.")
        try:text=data.decode("utf-8")
        except UnicodeError:skipped+=1;continue
        if "\x00" in text:skipped+=1;continue
        total+=len(data);items.append((name,text))
    return sorted(items),skipped

def archive(path):
    path=Path(path)
    # A private local archive supplied by the operator; no archive member writes.
    if path.is_symlink() or not path.is_file() or path.stat().st_size>64*1024*1024:
        raise ValueError("Archive is not a bounded regular file.")
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):raise ValueError("Archive must be regular.")
        if zipfile.is_zipfile(stream):
            with zipfile.ZipFile(stream) as z:
                infos=z.infolist()
                if len(infos)>MAX_ENTRIES:raise ValueError("Archive entry budget exceeded.")
                def rows():
                    for entry in infos:
                        name=entry.filename.rstrip("/")
                        checked_path(name)
                        mode=(entry.external_attr>>16)&0o170000
                        if mode not in {0,stat.S_IFREG,stat.S_IFDIR} or entry.flag_bits&1:
                            raise ValueError("Archive link, special or encrypted entry refused.")
                        if entry.is_dir():continue
                        if entry.file_size>max(1,entry.compress_size)*200:
                            raise ValueError("Archive expansion ratio exceeded.")
                        def read(e=entry):
                            with z.open(e) as f:return f.read(MAX_FILE+1)
                        yield name,entry.file_size,read
                return _collect(rows())
        stream.seek(0)
        # Streaming tar prevents loading an unbounded member list. Reject
        # oversize members before decompressing their bodies.
        with tarfile.open(fileobj=stream,mode="r|*") as t:
            def rows():
                count=0;expanded=0
                for entry in t:
                    count+=1;expanded+=entry.size
                    if count>MAX_ENTRIES or expanded>MAX_BYTES:raise ValueError("Tar expansion budget exceeded.")
                    name=entry.name.rstrip("/")
                    checked_path(name)
                    if entry.isdir():continue
                    if not entry.isfile() or entry.issparse():raise ValueError("Archive link or special entry refused.")
                    def read(e=entry):
                        f=t.extractfile(e)
                        if f is None:raise ValueError("Invalid tar member.")
                        with f:return f.read(MAX_FILE+1)
                    yield name,entry.size,read
            return _collect(rows())

def directory(root):
    root=Path(root)
    if root.is_symlink() or not root.is_dir():raise ValueError("Local directory required.")
    root=root.resolve()
    def rows():
        visited=0
        for parent,dirs,files in os.walk(root,followlinks=False):
            visited+=len(dirs)+len(files)
            if visited>MAX_ENTRIES:raise ValueError("Directory entry budget exceeded.")
            dirs[:]=sorted(d for d in dirs if d not in EXCLUDED and not d.startswith(".") and not (Path(parent)/d).is_symlink())
            for name in sorted(files):
                path=Path(parent)/name
                rel=path.relative_to(root).as_posix()
                if path.is_symlink() or not path.is_file():continue
                if not path.resolve().is_relative_to(root):raise ValueError("Source path outside root.")
                yield rel,path.stat().st_size,lambda p=path:_read_regular(p,MAX_FILE)
    return _collect(rows())

def committed(root,ref=None):
    ref=ref or revision(root)
    if type(ref) is not str or not SHA.fullmatch(ref) or git(root,"cat-file","-t",ref).strip()!=b"commit":
        raise ValueError("Exact committed revision required.")
    with analysis_scope(root,ref):
        _,items,skipped=tracked(root,ref,lambda name:language(name) is not None)
    for name,_ in items:checked_path(name)
    return ref,sorted(items),skipped

def snapshot_identity(items,skipped):
    return hashlib.sha256(canonical({"files":[[p,hashlib.sha256(s.encode("utf-8")).hexdigest()] for p,s in items],"skipped":skipped})).hexdigest()
