"""Opt-in operator preview of a known finding in the current committed snapshot."""
import io
from pathlib import Path
import re
import tokenize
from .projects import git
from .security import redact_secrets

def masked_source(source,suffix):
    # Mask string and comment literals to avoid displaying common PHI/secret values.
    if suffix==".py":
        lines=[list(line) for line in source.splitlines(keepends=True)]
        try:
            for token in tokenize.generate_tokens(io.StringIO(source).readline):
                if token.type not in {tokenize.STRING,tokenize.COMMENT,tokenize.NUMBER,getattr(tokenize,'FSTRING_MIDDLE',-1)}:
                    continue
                (start,col),(end,stop)=token.start,token.end
                for index in range(start-1,end):
                    if index>=len(lines):
                        break
                    a=col if index==start-1 else 0
                    b=stop if index==end-1 else len(lines[index])
                    for j in range(a,min(b,len(lines[index]))):
                        if lines[index][j] not in {"\n","\r"}:
                            lines[index][j]="•"
            return "".join("".join(line) for line in lines)
        except (tokenize.TokenError,IndentationError):
            raise ValueError("Source preview could not be safely tokenized.") from None
    # Conservative mask for other supported language literals; not a semantic parser.
    pattern=re.compile(r"//[^\n]*|--[^\n]*|/\*[\s\S]*?\*/|'(?:\\.|[^'\\])*'|\x22(?:\\.|[^\x22\\])*\x22|\x60(?:\\.|[^\x60\\])*\x60|\b\d+(?:\.\d+)?\b")
    return pattern.sub(lambda m:"".join(c if c in "\r\n" else "•" for c in m[0]),source)

def finding_context(registry,project_id,revision,file,line,rule):
    if not isinstance(file,str) or not re.fullmatch(r"[A-Za-z0-9_./-]{1,300}",file) or any(p in {"",".",".."} for p in file.split("/")) or type(line) is not int or not 1<=line<=300000:
        raise ValueError("Invalid finding location.")
    snapshot=registry.inventory(project_id)
    if revision!=snapshot["revision"]:
        raise ValueError("Preview is only available for the current committed revision.")
    findings=[*snapshot.get("findings",[]),*snapshot.get("policy_violations",[])]
    if not any(v.get("file")==file and v.get("line")==line and (v.get("rule_id") or v.get("rule"))==rule for v in findings):
        raise ValueError("The requested location is not a current finding.")
    root=registry.get(project_id)["root"]
    entry=git(root,"ls-tree","-l","-z",revision,"--",file).split(b"\0")
    if len(entry)!=2 or not entry[0]:
        raise ValueError("Finding source unavailable.")
    meta,path=entry[0].split(b"\t",1)
    mode,kind,sha,size=meta.decode().split()
    if path.decode()!=file or mode not in {"100644","100755"} or kind!="blob" or int(size)>262144:
        raise ValueError("Source preview unavailable.")
    source=git(root,"cat-file","blob",sha).decode("utf-8")
    masked=[redact_secrets(line) for line in masked_source(source,Path(file).suffix.lower()).splitlines()]
    if line>len(masked):
        raise ValueError("Source line unavailable.")
    return {"revision":revision,"file":file,"lines":[{"line":i+1,"text":masked[i][:500],"highlight":i+1==line} for i in range(max(0,line-3),min(len(masked),line+2))],"coverage":"Committed source context; literals/comments masked and known credentials redacted. Not an interprocedural taint trace."}
