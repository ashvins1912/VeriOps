"""Opt-in, bounded source-only compiler type checks. No project build/config execution."""
import json
import os
from pathlib import Path,PurePosixPath
import re
import shutil
import subprocess
import tempfile

SUPPORT=Path(__file__).parent/"compiler_support"
MAX_FILES=128
MAX_BYTES=2*1024*1024

def _report(language,items,command):
    count=len(items);selected=[];size=0
    # Git paths can differ by case on Linux but collide in Windows workspaces.
    # Reject the whole set rather than attributing declarations to wrong bytes.
    names=[path.casefold() for path,_ in items]
    if len(names)!=len(set(names)):
        return {"status":"partial","files":0,"skipped":count,"errors":None,"internal_calls":[]}
    for path,source in items:
        relative=PurePosixPath(path)
        data=source.encode("utf-8")
        if (relative.is_absolute() or any(part in {"",".",".."} for part in path.split("/")) or not re.fullmatch(r"[A-Za-z0-9_./$-]{1,240}",path)
            or len(selected)>=MAX_FILES or size+len(data)>MAX_BYTES):continue
        selected.append((path,data));size+=len(data)
    if not selected:
        return {"status":"partial" if count else "checked","files":0,"skipped":count,"errors":0,"internal_calls":[]}
    env={k:v for k,v in os.environ.items() if k.upper() in {"PATH","SYSTEMROOT","WINDIR","TEMP","TMP","TMPDIR","LANG","LC_ALL"}}
    try:
        with tempfile.TemporaryDirectory(prefix="veriops-semantic-") as folder:
            root=Path(folder);src=root/"source";src.mkdir()
            files=[];line_counts=[]
            for path,data in selected:
                target=src/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
                files.append(path);line_counts.append(data.count(b"\n")+1)
            (root/"empty").mkdir()
            proc=subprocess.run([*command,str(src),str(root/"empty"),*files],cwd=root,env={**env,"HOME":folder,"USERPROFILE":folder},stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=40,check=True)
            if len(proc.stdout)>1024*1024:raise ValueError("Compiler output budget.")
            rows=proc.stdout.decode("utf-8").splitlines()
            if not rows or len(rows)>5001 or not re.fullmatch(r"errors\t[0-9]{1,7}",rows[0]):raise ValueError("Compiler response invalid.")
            errors=int(rows[0].split("\t")[1]);calls=[]
            for row in rows[1:]:
                fields=row.split("\t")
                if len(fields)!=4 or fields[0]!="call" or not all(re.fullmatch(r"[0-9]{1,7}",x) for x in fields[1:]):raise ValueError("Compiler call invalid.")
                caller,target,line=map(int,fields[1:])
                if not 0<=caller<len(files) or not 0<=target<len(files) or not 1<=line<=min(262145,line_counts[caller]):raise ValueError("Compiler call out of bounds.")
                calls.append({"from":files[caller],"to":files[target],"line":line,"evidence":"compiler_resolved_declaration"})
            if errors and calls:raise ValueError("Incomplete type checks cannot publish resolved calls.")
            complete=not errors and len(files)==count
            return {"status":"checked" if complete else "partial","files":len(files),"skipped":count-len(files),"errors":errors,"internal_calls":sorted(calls,key=lambda x:(x["from"],x["line"],x["to"])) if complete else []}
    except (OSError,ValueError,UnicodeError,subprocess.SubprocessError):
        return {"status":"unavailable","files":0,"skipped":count,"errors":None,"internal_calls":[]}

def semantic_report(items):
    enabled=os.environ.get("VERIOPS_COMPILER_SEMANTICS")=="1"
    result={}
    for language,suffixes in (("java",{".java"}),("typescript",{".js",".jsx",".ts",".tsx",".mjs",".cjs"})):
        sources=[(p,s) for p,s in items if Path(p).suffix in suffixes]
        command=None
        if enabled and language=="java" and os.environ.get("VERIOPS_JAVA_PARSER")=="1":
            exe=shutil.which("java")
            if exe:command=[exe,str(SUPPORT/"JavaSemantic.java")]
        if enabled and language=="typescript" and os.environ.get("VERIOPS_TYPESCRIPT_MODULE"):
            exe=shutil.which("node");module=Path(os.environ["VERIOPS_TYPESCRIPT_MODULE"])
            if exe and module.is_absolute() and module.is_file():command=[exe,str(SUPPORT/"typescript_semantic.cjs"),str(module.resolve())]
        result[language]=_report(language,sources,command) if command else {"status":"disabled" if not enabled else "unavailable","files":0,"skipped":len(sources),"errors":None,"internal_calls":[]}
    return {**result,"coverage":"Bounded source-only Java/TypeScript compiler checks with standard libraries; no project dependencies, config, annotation processing, build, emit, or cross-language dataflow. Resolved calls published only when checked sources have no compiler errors."}
