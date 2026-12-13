"""Optional, bounded compiler syntax adapters on committed source only."""
import os
import hashlib
import posixpath
from collections import defaultdict
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from .security import redact_data

SUPPORT=Path(__file__).parent/"compiler_support"
LIMIT=256
BYTE_LIMIT=4*1024*1024
ROW_LIMIT=10000
KINDS={"class","interface","enum","record","function","method","type_alias"}

def _selected(items):
    selected=[];size=0
    for path,source in items:
        encoded=source.encode("utf-8")
        if len(selected)>=LIMIT or size+len(encoded)>BYTE_LIMIT:
            continue
        selected.append((path,encoded));size+=len(encoded)
    return selected

def _run(language,items,command):
    selected=_selected(items)
    symbols=[];errors=set();processed=set();imports=[];qualified=[]
    env={k:v for k,v in os.environ.items() if k.upper() in {"PATH","SYSTEMROOT","WINDIR","TEMP","TMP","TMPDIR","LANG","LC_ALL"}}
    try:
        with tempfile.TemporaryDirectory(prefix="veriops-compiler-") as folder:
            root=Path(folder);files=[]
            for i,(path,data) in enumerate(selected):
                name=str(i)+Path(path).suffix
                (root/name).write_bytes(data);files.append(name)
            if selected:
                result=subprocess.run([*command,*files],cwd=root,env={**env,"HOME":folder,"USERPROFILE":folder},stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,check=True)
                if len(result.stdout)>2*1024*1024:raise ValueError("Compiler evidence exceeds budget.")
                rows=result.stdout.decode("utf-8").splitlines()
                if len(rows)>ROW_LIMIT+LIMIT*2:raise ValueError("Compiler row budget exceeded.")
                for row in rows:
                    parts=row.split("\t")
                    if len(parts)!=4:raise ValueError("Invalid compiler evidence.")
                    num,kind,name,line=parts
                    if not num.isdecimal() or int(num)>=len(selected):raise ValueError("Invalid file index.")
                    idx=int(num);path=selected[idx][0]
                    if kind=="parsed":processed.add(idx);continue
                    if kind=="error":errors.add(path);continue
                    if kind in {"import","qualified_type"}:
                        pattern=r"[A-Za-z_$][A-Za-z0-9_$.]{0,399}" if language=="java" else r"\.{1,2}/[A-Za-z0-9_.$/-]{1,398}"
                        if not re.fullmatch(pattern,name) or line!="0" or (kind=="qualified_type" and language!="java"):raise ValueError("Invalid compiler import evidence.")
                        (imports if kind=="import" else qualified).append({"file":path,"name":name})
                        continue
                    if kind not in KINDS or not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{0,199}",name) or not line.isdecimal() or not 1<=int(line)<=262145:
                        raise ValueError("Invalid compiler symbol.")
                    symbols.append({"file":path,"name":name,"kind":kind,"line":int(line),"evidence":"compiler_syntax"})
                if len(processed)!=len(selected):raise ValueError("Incomplete compiler response.")
    except (OSError,ValueError,UnicodeError,subprocess.SubprocessError):
        return {"status":"unavailable","files":0,"skipped":len(items),"parse_errors":[],"symbols":[]}
    skipped=len(items)-len(selected)
    return {"status":"partial" if skipped or errors else "parsed","files":len(selected),"skipped":skipped,"parse_errors":sorted(errors),
            "symbols":sorted((s for s in symbols if s["file"] not in errors),key=lambda s:(s["file"],s["line"],s["name"],s["kind"])),
            "imports":sorted((s for s in imports if s["file"] not in errors),key=lambda s:(s["file"],s["name"])),
            "qualified_types":sorted((s for s in qualified if s["file"] not in errors),key=lambda s:(s["file"],s["name"]))}

def _cached(language,items,command,cache,scope):
    # Toolchain identity is explicitly supplied by the operator; cache stays advisory.
    identity=os.environ.get("VERIOPS_COMPILER_TOOLCHAIN_ID","")
    if not cache or not re.fullmatch(r"[a-f0-9]{64}",identity):
        return _run(language,items,command)
    try:
        hasher=hashlib.sha256()
        for path in (Path(__file__),Path(command[1]),Path(command[0]).resolve(),*(Path(p) for p in command[2:])):
            with path.open("rb") as stream:
                for block in iter(lambda:stream.read(1024*1024),b""):hasher.update(block)
        key_prefix=hashlib.sha256(repr((scope,language,command,identity,hasher.hexdigest())).encode()).hexdigest()
    except OSError:
        return _run(language,items,command)
    selected=_selected(items);rows={};missing=[];keys={}
    for path,data in selected:
        key=hashlib.sha256((key_prefix+":"+Path(path).suffix+":"+hashlib.sha256(data).hexdigest()).encode()).hexdigest()
        keys[path]=key
        hit=cache.compiler_get(key)
        if hit is None:missing.append((path,data.decode("utf-8")))
        else:rows[path]=hit
    actual=_run(language,missing,command)
    if actual["status"]=="unavailable":
        return actual | {"skipped":len(items)}
    errors=set(actual["parse_errors"])
    for path,_ in missing:
        if path in errors:continue
        row={name:[{k:v for k,v in item.items() if k!="file"} for item in actual.get(name,[]) if item["file"]==path] for name in ("symbols","imports","qualified_types")}
        rows[path]=row
        # Do not persist unredacted secret-like symbols or import specifiers.
        if redact_data(row)==row:cache.compiler_put(keys[path],row)
    output={name:[] for name in ("symbols","imports","qualified_types")}
    for path,row in rows.items():
        for name in output:output[name].extend({"file":path,**item} for item in row[name])
    if sum(map(len,output.values()))>ROW_LIMIT:
        return _run(language,items,command)
    for name in output:output[name].sort(key=lambda item:(item["file"],item.get("line",0),item["name"],item.get("kind","")))
    skipped=len(items)-len(selected)
    return {"status":"partial" if skipped or errors else "parsed","files":len(selected),"skipped":skipped,"parse_errors":sorted(errors),**output}

def _dependencies(result,items):
    all_paths={path for path,_ in items};edges=set();unresolved=0
    java=result["java"];ts=result["typescript"]
    known=defaultdict(set)
    for row in java.get("qualified_types",[]):known[row["name"]].add(row["file"])
    for row in java.get("imports",[]):
        matches=known[row["name"]]
        if len(matches)==1:edges.add((row["file"],next(iter(matches))))
        else:unresolved+=1
    for row in ts.get("imports",[]):
        path=row["file"]
        base=posixpath.normpath(posixpath.join(posixpath.dirname(path),row["name"]))
        matches=set()
        if not base.startswith("../") and not base.startswith("/"):
            matches={p for p in (base,*(base+ext for ext in (".ts",".tsx",".js",".jsx",".mjs",".cjs")),*(base+"/index"+ext for ext in (".ts",".tsx",".js",".jsx"))) if p in all_paths and Path(p).suffix in {".ts",".tsx",".js",".jsx",".mjs",".cjs"}}
        if len(matches)==1:edges.add((path,next(iter(matches))))
        else:unresolved+=1
    return [{"from":a,"to":b} for a,b in sorted(edges) if a!=b],unresolved

def compiler_index(items,cache=None,scope=None):
    result={}
    for language,suffixes in (("java",{".java"}),("typescript",{".js",".jsx",".ts",".tsx",".mjs",".cjs"})):
        sources=[(p,s) for p,s in items if Path(p).suffix in suffixes]
        command=None
        if language=="java" and os.environ.get("VERIOPS_JAVA_PARSER")=="1":
            exe=shutil.which("java")
            if exe:command=[exe,str(SUPPORT/"JavaSyntax.java")]
        if language=="typescript" and os.environ.get("VERIOPS_TYPESCRIPT_MODULE"):
            module=Path(os.environ["VERIOPS_TYPESCRIPT_MODULE"])
            exe=shutil.which("node")
            if exe and module.is_absolute() and module.is_file():
                command=[exe,str(SUPPORT/"typescript.cjs"),str(module.resolve())]
        enabled=os.environ.get("VERIOPS_JAVA_PARSER")=="1" if language=="java" else bool(os.environ.get("VERIOPS_TYPESCRIPT_MODULE"))
        result[language]=_cached(language,sources,command,cache,scope) if command else {"status":"unavailable" if enabled else "disabled","files":0,"skipped":len(sources),"parse_errors":[],"symbols":[]}
    from .compiler_semantics import semantic_report
    semantics=semantic_report(items)
    dependencies,unresolved=_dependencies(result,items)
    return redact_data({**result,"semantic_checks":semantics,"dependencies":dependencies,"unresolved_imports":unresolved,"coverage":"Compiler syntax declarations and unambiguous explicit Java/relative TS imports; no whole-program type resolution, build, or runtime execution."})
