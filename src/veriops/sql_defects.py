"""Bounded SQL defect review; never execute SQL or infer a database dialect."""
import bisect
import re

RULES={
 "SQL-DEF-001":("HIGH","UPDATE or DELETE has no outer WHERE clause; review intended affected rows."),
 "SQL-DEF-002":("HIGH","Literal tautology in mutation WHERE predicate; review intended affected rows."),
 "SQL-DEF-003":("MEDIUM","Comparison to SQL NULL yields UNKNOWN; review IS NULL or IS NOT NULL semantics."),
 "SQL-DEF-004":("MEDIUM","Literal NOT IN list contains NULL; review three-valued logic."),
 "SQL-DEF-005":("HIGH","Literal zero divisor; review dialect-specific error or NULL behavior."),
 "SQL-DEF-006":("HIGH","Explicit INSERT column count differs from simple literal VALUES row."),
 "SQL-DEF-007":("HIGH","Repeated unquoted column name in simple CREATE TABLE definition."),
}
WORD=re.compile(r"[A-Za-z_][A-Za-z0-9_$]*")
NUM=re.compile(r"[0-9]+(?:\.[0-9]+)?")
TOKEN=re.compile(r"[A-Za-z_][A-Za-z0-9_$]*|[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|!=|<>|>=|<=|::|:=|\|\||.")
DOLLAR=re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")

def tokenize(source):
    tokens=[];i=0;n=len(source)
    while i<n:
        c=source[i]
        if c.isspace():i+=1;continue
        if source.startswith("--",i):
            end=source.find("\n",i);i=n if end<0 else end+1;continue
        if source.startswith("/*",i):
            end=source.find("*/",i+2)
            if end<0 or source.find("/*",i+2,end)>=0:return [],"nested_or_unclosed_comment"
            # MySQL executable comments must not be silently ignored.
            if source.startswith("/*!",i):return [],"dialect_specific_executable_comment"
            i=end+2;continue
        if c=="$" and DOLLAR.match(source,i):return [],"dollar_quoted_or_procedural_sql_not_evaluated"
        if c in "'\"\x60[":
            end="]" if c=="[" else c;j=i+1
            while j<n:
                if source[j]=="\\":return [],"dialect_specific_quote_escape_not_evaluated"
                if source[j]==end:
                    if j+1<n and source[j+1]==end:j+=2;continue
                    break
                j+=1
            if j==n:return [],"unterminated_sql_quote"
            tokens.append(("<STRING>" if c=="'" else "<IDENT>",i));i=j+1
        elif c in "#\\":return [],"dialect_specific_directive_not_evaluated"
        else:
            m=TOKEN.match(source,i)
            if not m:return [],"unsupported_sql_token"
            tokens.append((m[0].upper(),i));i=m.end()
        if len(tokens)>20000:return [],"sql_token_budget_exceeded"
    return tokens,None

def statements(tokens):
    out=[];start=0;depth=0
    for i,(w,_) in enumerate(tokens):
        if w=="(":depth+=1
        elif w==")":
            depth-=1
            if depth<0:return [],"unbalanced_sql_parentheses"
        elif w==";" and not depth:
            if i>start:out.append(tokens[start:i])
            start=i+1
    if depth:return [],"unbalanced_sql_parentheses"
    if start<len(tokens):out.append(tokens[start:])
    return (out,None) if len(out)<=1000 else ([],"sql_statement_budget_exceeded")

def outer(words):
    depth=0
    for i,w in enumerate(words):
        if w==")":depth-=1
        if depth==0:yield i,w
        if w=="(":depth+=1

def literal_count(words):
    fields=[];current=[]
    for w in words:
        if w==",":fields.append(current);current=[]
        else:current.append(w)
    fields.append(current)
    for f in fields:
        if len(f)==1 and (f[0] in {"NULL","TRUE","FALSE","DEFAULT","<STRING>"} or NUM.fullmatch(f[0])):continue
        if len(f)==2 and f[0] in {"+","-"} and NUM.fullmatch(f[1]):continue
        return None
    return len(fields)

def review(path,source):
    tokens,reason=tokenize(source)
    if reason:return [],[{"file":path,"reason":reason}]
    groups,reason=statements(tokens)
    if reason:return [],[{"file":path,"reason":reason}]
    starts=[0]+[m.end() for m in re.finditer("\n",source)]
    hits=[];gaps=[];seen=set()
    def pos(offset):
        line=bisect.bisect_right(starts,offset)
        return line,offset-starts[line-1]+1
    def gap(stmt,reason):
        gaps.append({"file":path,"line":pos(stmt[0][1])[0],"reason":reason})
    def add(rule,offset):
        line,column=pos(offset);key=(rule,line,column)
        if key in seen:return
        seen.add(key);severity,message=RULES[rule]
        hits.append({"file":path,"line":line,"column":column,"rule_id":rule,"severity":severity,"remediation_principle":message,"automatic_candidate":False})
    # Procedural bodies can contain semicolons which do not delimit top-level statements.
    if any(stmt[0][0] in {"DO","DECLARE","DELIMITER","BEGIN"} or stmt[0][0]=="CREATE" and any(x[0] in {"FUNCTION","PROCEDURE","TRIGGER","PACKAGE"} for x in stmt[:5]) for stmt in groups):
        return [],[{"file":path,"reason":"procedural_sql_not_evaluated"}]
    for stmt in groups:
        w=[x[0] for x in stmt];head=w[0];top=list(outer(w))
        if head not in {"SELECT","INSERT","UPDATE","DELETE","CREATE","ALTER","DROP","TRUNCATE","COMMIT","ROLLBACK","GRANT","REVOKE","SET","START"}:
            gap(stmt,"unsupported_or_complex_sql_statement");continue
        wh=next((i for i,x in top if x=="WHERE"),None)
        if head in {"UPDATE","DELETE"}:
            valid=(head=="UPDATE" and any(x=="SET" for _,x in top)) or (head=="DELETE" and len(w)>2 and w[1]=="FROM")
            if valid:
                if wh is None:add("SQL-DEF-001",stmt[0][1])
                else:
                    end=next((i for i,x in top if i>wh and x in {"RETURNING","ORDER","LIMIT","OPTION"}),len(w))
                    pred=w[wh+1:end]
                    if pred[:1]==["("] and pred[-1:]==[")"] and pred.count("(")==1:pred=pred[1:-1]
                    if pred in (["1","=","1"],["TRUE"]):add("SQL-DEF-002",stmt[wh][1])
            else:gap(stmt,"unsupported_mutation_syntax")
        if head in {"SELECT","INSERT","UPDATE","DELETE"}:
            # Compare only in explicit outer predicate region, never SET assignments or aliases.
            end=next((i for i,x in top if wh is not None and i>wh and x in {"ORDER","GROUP","HAVING","RETURNING","LIMIT","UNION","OPTION"}),len(w))
            for i in range(len(w)-1):
                x=w[i]
                if wh is not None and wh<i<end-1 and (x in {"=","!=","<>"} and w[i+1]=="NULL" or x=="NULL" and w[i+1] in {"=","!=","<>"}):add("SQL-DEF-003",stmt[i][1])
                if x=="/" and i>0 and NUM.fullmatch(w[i-1]) and NUM.fullmatch(w[i+1]) and float(w[i+1])==0 and (i+2==len(w) or w[i+2] not in {".","::","("}):add("SQL-DEF-005",stmt[i][1])
                if w[i:i+3]==["NOT","IN","("]:
                    close=next((j for j in range(i+3,len(w)) if w[j] in {"(",")"}),None)
                    if close is not None and w[close]==")" and "NULL" in w[i+3:close] and literal_count(w[i+3:close]) is not None:add("SQL-DEF-004",stmt[i][1])
        if head=="INSERT" and w[1:2]==["INTO"]:
            start=next((i for i,x in top if x=="("),None)
            if start is not None and start>=3:
                end=next((j for j in range(start+1,len(w)) if w[j] in {"(",")"}),None)
                if end is not None and w[end]==")" and w[end+1:end+3]==["VALUES","("]:
                    cols=w[start+1:end];j=end+2
                    if len(cols)%2 and all(WORD.fullmatch(x) for x in cols[::2]) and all(x=="," for x in cols[1::2]):
                        while j<len(w) and w[j]=="(":
                            close=next((k for k in range(j+1,len(w)) if w[k] in {"(",")"}),None)
                            if close is None or w[close]!=")":break
                            count=literal_count(w[j+1:close])
                            if count is not None and count!=len(cols[::2]):add("SQL-DEF-006",stmt[j][1])
                            if w[close+1:close+3]!=[",","("]:break
                            j=close+2
        if w[:2]==["CREATE","TABLE"]:
            start=next((i for i,x in top if x=="("),None)
            if start is not None and start>=3 and w[-1]==")":
                parts=[];begin=start+1;depth=0
                for i in range(begin,len(w)-1):
                    if w[i]=="(":depth+=1
                    elif w[i]==")":depth-=1
                    elif w[i]=="," and depth==0:parts.append((begin,i));begin=i+1
                parts.append((begin,len(w)-1));names=set()
                for begin,end in parts:
                    if end-begin<2 or not WORD.fullmatch(w[begin]) or w[begin] in {"CONSTRAINT","PRIMARY","FOREIGN","UNIQUE","CHECK","EXCLUDE","LIKE","KEY","INDEX","FULLTEXT","SPATIAL"}:continue
                    if w[begin] in names:add("SQL-DEF-007",stmt[begin][1])
                    names.add(w[begin])
    return hits,gaps
