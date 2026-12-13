"""Optional, bounded compiler syntax adapters on committed source only."""
import os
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

def _run(language,items,command):
    selected=[];size=0
    for path,source in items:
        encoded=source.encode("utf-8")
        if len(selected)>=LIMIT or size+len(encoded)>BYTE_LIMIT:
            continue
        selected.append((path,encoded));size+=len(encoded)
    symbols=[];errors=set();processed=set()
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
                    if kind not in KINDS or not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{0,199}",name) or not line.isdecimal() or not 1<=int(line)<=262145:
                        raise ValueError("Invalid compiler symbol.")
                    symbols.append({"file":path,"name":name,"kind":kind,"line":int(line),"evidence":"compiler_syntax"})
                if len(processed)!=len(selected):raise ValueError("Incomplete compiler response.")
    except (OSError,ValueError,UnicodeError,subprocess.SubprocessError):
        return {"status":"unavailable","files":0,"skipped":len(items),"parse_errors":[],"symbols":[]}
    skipped=len(items)-len(selected)
    return {"status":"partial" if skipped or errors else "parsed","files":len(selected),"skipped":skipped,"parse_errors":sorted(errors),"symbols":sorted((s for s in symbols if s["file"] not in errors),key=lambda s:(s["file"],s["line"],s["name"],s["kind"]))}

def compiler_index(items):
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
        result[language]=_run(language,sources,command) if command else {"status":"unavailable" if enabled else "disabled","files":0,"skipped":len(sources),"parse_errors":[],"symbols":[]}
    return redact_data({**result,"coverage":"Compiler syntax declarations only; no whole-program type resolution, build, or runtime execution."})
