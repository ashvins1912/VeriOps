"""Static migration deployment-risk leads; never executes migrations."""
import re
import ast
from .analysis_context import parse_source
from pathlib import PurePosixPath
from .tracked import tracked
from .security import redact_data

def migration_file(path):
    return bool(re.search(r"(?:^|/)(?:migrations?|versions|flyway|liquibase|db/migrate)(?:/|$)",path,re.I)) and PurePosixPath(path).suffix in {".sql",".py",".xml",".yaml",".yml"}
def migration_audit(root,ref=None):
    ref,items,skipped=tracked(root,ref,migration_file)
    hits=[]
    def add(path,line,rule,severity,message):
        hits.append({"file":path,"line":line,"rule_id":rule,"severity":severity,"remediation_principle":message})
    for path,source in items:
        code=re.sub(r"(?m)^[ \t]*(?:--|#).*","",source)
        for pattern,rule,severity,message in [
            (r"\b(?:DROP\s+(?:TABLE|COLUMN)|TRUNCATE(?:\s+TABLE)?|op\.drop_(?:table|column)\s*\(|dropTable\b|dropColumn\b)","MIG-001","BLOCKER","Use phased deprecation, verified backups and a reviewed rollback strategy."),
            (r"\bADD\s+(?:COLUMN\s+)?[^;]{0,4096}?\bNOT\s+NULL\b[^;]{0,4096}","MIG-002","HIGH","Add nullable column, backfill, then enforce constraint in a later deployment."),
            (r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\b[^;]{0,4096}","MIG-003","HIGH","Review online index creation for the actual database dialect.")]:
            for m in re.finditer(pattern,code,re.I):
                if rule=="MIG-002" and re.search(r"\bDEFAULT\b",m[0],re.I):continue
                if rule=="MIG-003" and re.search(r"\bCONCURRENTLY\b|ALGORITHM\s*=\s*INPLACE.*LOCK\s*=\s*NONE",m[0],re.I):continue
                add(path,code.count("\n",0,m.start())+1,rule,severity,message)
        if path.endswith(".py"):
            try:
                tree=parse_source(source)
            except SyntaxError:
                skipped+=1
                continue
            for node in ast.walk(tree):
                if not isinstance(node,ast.Call) or not isinstance(node.func,ast.Attribute):
                    continue
                if isinstance(node.func.value,ast.Name) and node.func.value.id=="op" and node.func.attr=="add_column":
                    for col in node.args:
                        if isinstance(col,ast.Call) and (isinstance(col.func,ast.Attribute) and col.func.attr=="Column" or isinstance(col.func,ast.Name) and col.func.id=="Column"):
                            opts={k.arg:k.value for k in col.keywords}
                            nullable=opts.get("nullable")
                            if isinstance(nullable,ast.Constant) and nullable.value is False and "server_default" not in opts:
                                add(path,node.lineno,"MIG-002","HIGH","Add nullable column, backfill and enforce constraint in a later deployment.")
                if isinstance(node.func.value,ast.Name) and node.func.value.id=="op" and node.func.attr=="create_index":
                    opts={k.arg:k.value for k in node.keywords}
                    concurrent=opts.get("postgresql_concurrently")
                    if not isinstance(concurrent,ast.Constant) or concurrent.value is not True:
                        add(path,node.lineno,"MIG-003","HIGH","Review database-specific online index creation and transaction behavior.")
        if path.endswith(".py") and "def upgrade(" in source and not re.search(r"def downgrade\s*\(",source):
            add(path,1,"MIG-004","MEDIUM","Provide a tested downgrade or documented forward recovery.")
    return redact_data({"revision":ref,"findings":hits,"skipped":skipped,"coverage":"Static deployment-risk patterns; dialect, rollback and actual database compatibility require review."})
