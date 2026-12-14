"""Small, deliberately fail-closed parsers for explicitly declared lineage links.

Not a general TS compiler, ORM resolver, SQL migration engine or runtime taint
proof. Unsupported syntax is surfaced instead of approximated as a clean scan.
"""
import ast
import hashlib
import re
from pathlib import PurePosixPath
from .production_acceptance import _decode

IDENT=r"[A-Za-z_][A-Za-z0-9_]{0,79}"
SCALARS={"string","integer","number","boolean","decimal"}
MAX_FIELDS=100

def source_ref(layer,path,source,line,**extra):
    return {"layer":layer,"file":path,"line":line,"source_text_sha256":hashlib.sha256(source.encode("utf-8")).hexdigest(),**extra}

def safe_path(path):
    return isinstance(path,str) and len(path)<=240 and bool(re.fullmatch(r"[A-Za-z0-9_./-]+",path)) and not path.startswith("/") and all(p not in {"",".",".."} for p in path.split("/"))

def _unique(rows):
    if len(rows)>MAX_FIELDS or len({r["field"] for r in rows})!=len(rows):
        raise ValueError("Ambiguous or oversized field set.")
    return {r["field"]:r for r in rows}

def ts_interface(path,source,name):
    pattern=re.compile(r"(?m)^[ \t]*(?:export[ \t]+)?interface[ \t]+"+re.escape(name)+r"[ \t]*\{[ \t]*\r?\n")
    matches=list(pattern.finditer(source))
    if len(matches)!=1:raise ValueError("Explicit flat TS interface required.")
    m=matches[0];end=re.search(r"(?m)^[ \t]*\}[ \t]*;?[ \t]*\r?$",source[m.end():])
    if not end:raise ValueError("Unsupported TS interface.")
    rows=[]
    for i,line in enumerate(source[m.end():m.end()+end.start()].splitlines(),source.count("\n",0,m.end())+1):
        if not line.strip():continue
        field=re.fullmatch(r"\s*("+IDENT+r")(\?)?\s*:\s*(string|number|boolean)(\s*\|\s*null)?\s*;\s*",line)
        if not field:raise ValueError("Unsupported TS field syntax.")
        rows.append(source_ref("UI",path,source,i,field=field[1],type=field[3],required=not field[2],nullable=bool(field[4])))
    return _unique(rows)

def ui_route(path,source,route,method):
    # A literal fetch call is only lexical evidence; no imported binding proof.
    pattern=re.compile(r"""fetch\s*\(\s*(['"])"""+re.escape(route)+r"""\1\s*,\s*\{\s*method\s*:\s*(['"])"""+re.escape(method)+r"""\2""")
    hits=[m for m in pattern.finditer(source) if not source[source.rfind("\n",0,m.start())+1:m.start()].lstrip().startswith(("//","/*","*"))]
    if len(hits)!=1:raise ValueError("Unique literal UI route/method declaration required.")
    return source_ref("UI",path,source,source.count("\n",0,hits[0].start())+1,method=method,route=route)

def _py_type(node):
    mapping={"str":"string","int":"integer","float":"number","bool":"boolean","Decimal":"decimal"}
    if isinstance(node,ast.Name) and node.id in mapping:return mapping[node.id],False
    if isinstance(node,ast.BinOp) and isinstance(node.op,ast.BitOr):
        if isinstance(node.right,ast.Constant) and node.right.value is None:
            kind,nullable=_py_type(node.left);return kind,True
        if isinstance(node.left,ast.Constant) and node.left.value is None:
            kind,nullable=_py_type(node.right);return kind,True
    if isinstance(node,ast.Subscript) and isinstance(node.value,ast.Name) and node.value.id=="Optional":
        kind,_=_py_type(node.slice);return kind,True
    raise ValueError("Unsupported Python annotation.")

def api_models(path,source,handler,route,method,request,response):
    tree=ast.parse(source)
    if sum(1 for _ in ast.walk(tree))>20000:raise ValueError("AST budget exceeded.")
    functions=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and n.name==handler]
    if len(functions)!=1:raise ValueError("Unique API handler required.")
    fn=functions[0]
    decorators=[d for d in fn.decorator_list if isinstance(d,ast.Call) and isinstance(d.func,ast.Attribute) and isinstance(d.func.value,ast.Name) and d.func.value.id in {"app","router"} and d.func.attr.upper()==method and len(d.args)==1 and isinstance(d.args[0],ast.Constant) and d.args[0].value==route and any(k.arg=="response_model" and isinstance(k.value,ast.Name) and k.value.id==response for k in d.keywords)]
    if len(decorators)!=1:raise ValueError("Explicit matching API route and response model required.")
    args=[a for a in (*fn.args.posonlyargs,*fn.args.args,*fn.args.kwonlyargs) if isinstance(a.annotation,ast.Name) and a.annotation.id==request]
    if len(args)!=1:raise ValueError("Explicit request model binding required.")
    def fields(name):
        classes=[n for n in tree.body if isinstance(n,ast.ClassDef) and n.name==name]
        if len(classes)!=1:raise ValueError("Unique API model required.")
        cls=classes[0]
        if cls.decorator_list or cls.keywords or len(cls.bases)!=1 or not isinstance(cls.bases[0],ast.Name) or cls.bases[0].id!="BaseModel":raise ValueError("Direct flat BaseModel required.")
        rows=[]
        for n in cls.body:
            if isinstance(n,ast.Expr) and isinstance(n.value,ast.Constant) and isinstance(n.value.value,str):continue
            if not isinstance(n,ast.AnnAssign) or not isinstance(n.target,ast.Name) or not n.simple:raise ValueError("Unsupported model member.")
            kind,nullable=_py_type(n.annotation)
            if n.value is not None and not isinstance(n.value,ast.Constant):raise ValueError("Unsupported default or validation.")
            required=n.value is None or n.value.value is Ellipsis
            if isinstance(n.value,ast.Constant) and n.value.value is None and not nullable:raise ValueError("Ambiguous nullable default.")
            rows.append(source_ref("API",path,source,n.lineno,field=n.target.id,type=kind,required=required,nullable=nullable))
        return _unique(rows)
    return source_ref("API",path,source,decorators[0].lineno,method=method,route=route),fields(request),fields(response),fn

def sql_table(path,source,table):
    # A CREATE TABLE declaration only; later migrations may change it.
    start=re.compile(r"(?im)^[ \t]*CREATE[ \t]+TABLE[ \t]+"+re.escape(table)+r"[ \t]*\([ \t]*\r?\n")
    matches=list(start.finditer(source))
    if len(matches)!=1:raise ValueError("Unique flat CREATE TABLE required.")
    m=matches[0];end=re.search(r"(?m)^[ \t]*\)[ \t]*;[ \t]*\r?$",source[m.end():])
    if not end:raise ValueError("Unsupported SQL table.")
    rows=[]
    types={"TEXT":"string","VARCHAR":"string","CHAR":"string","INTEGER":"integer","INT":"integer","BIGINT":"integer","SMALLINT":"integer","NUMERIC":"decimal","DECIMAL":"decimal","REAL":"number","FLOAT":"number","DOUBLE PRECISION":"number","BOOLEAN":"boolean"}
    for i,line in enumerate(source[m.end():m.end()+end.start()].splitlines(),source.count("\n",0,m.end())+1):
        if not line.strip():continue
        column=re.fullmatch(r"\s*("+IDENT+r")\s+(DOUBLE PRECISION|[A-Za-z]+)(?:\s*\((\d{1,5})(?:\s*,\s*(\d{1,5}))?\))?((?:\s+(?:NOT NULL|UNIQUE|PRIMARY KEY))*)\s*,?\s*",line,re.I)
        if not column or column[2].upper() not in types:raise ValueError("Unsupported SQL column or table constraint.")
        flags=column[5].upper()
        rows.append(source_ref("DB",path,source,i,field=column[1],type=types[column[2].upper()],required="NOT NULL" in flags or "PRIMARY KEY" in flags,nullable=not ("NOT NULL" in flags or "PRIMARY KEY" in flags),unique="UNIQUE" in flags or "PRIMARY KEY" in flags,precision=int(column[3]) if column[3] else None,scale=int(column[4]) if column[4] else None))
    return _unique(rows)

def event_schema(path,source):
    data=_decode(source)
    if not isinstance(data,dict) or set(data)-{"type","properties","required","title","description"} or data.get("type")!="object":raise ValueError("Flat JSON event schema required.")
    props=data.get("properties");required=data.get("required",[])
    if not isinstance(props,dict) or len(props)>MAX_FIELDS or not isinstance(required,list) or any(not isinstance(n,str) or n not in props for n in required):raise ValueError("Invalid event fields.")
    if len(required)!=len(set(required)):raise ValueError("Duplicate required event field.")
    rows=[]
    for field,definition in props.items():
        if not re.fullmatch(IDENT,field) or not isinstance(definition,dict) or set(definition)!={"type"}:raise ValueError("Unsupported event field.")
        kind=definition["type"];nullable=False
        if isinstance(kind,list):
            if len(kind)!=2 or not all(isinstance(v,str) for v in kind) or kind.count("null")!=1:raise ValueError("Unsupported event union.")
            kind=next(v for v in kind if v!="null");nullable=True
        if not isinstance(kind,str) or kind not in SCALARS:raise ValueError("Unsupported event field.")
        locations=list(re.finditer(r'(?m)^[ \t]*"'+re.escape(field)+r'"\s*:\s*\{',source))
        if len(locations)!=1:raise ValueError("Unambiguous event coordinate required.")
        rows.append(source_ref("EVENT",path,source,source.count("\n",0,locations[0].start())+1,field=field,type=kind,required=field in required,nullable=nullable))
    return _unique(rows)
