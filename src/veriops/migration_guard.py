"""Static migration deployment-risk leads; never executes migrations."""
import re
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
        code=re.sub(r"(?m)^\s*(?:--|#).*","",source)
        for pattern,rule,severity,message in [
            (r"\b(?:DROP\s+(?:TABLE|COLUMN)|TRUNCATE(?:\s+TABLE)?|op\.drop_(?:table|column)\s*\(|dropTable\b|dropColumn\b)","MIG-001","BLOCKER","Use phased deprecation, verified backups and a reviewed rollback strategy."),
            (r"\bADD\s+(?:COLUMN\s+)?[^;\n]*\bNOT\s+NULL\b[^;\n]*","MIG-002","HIGH","Add nullable column, backfill, then enforce constraint in a later deployment."),
            (r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\b[^;\n]*","MIG-003","HIGH","Review online index creation for the actual database dialect.")]:
            for m in re.finditer(pattern,code,re.I):
                if rule=="MIG-002" and re.search(r"\bDEFAULT\b",m[0],re.I):continue
                if rule=="MIG-003" and re.search(r"\bCONCURRENTLY\b|ALGORITHM\s*=\s*INPLACE.*LOCK\s*=\s*NONE",m[0],re.I):continue
                add(path,code.count("\n",0,m.start())+1,rule,severity,message)
        if path.endswith(".py") and "def upgrade(" in source and not re.search(r"def downgrade\s*\(",source):
            add(path,1,"MIG-004","MEDIUM","Provide a tested downgrade or documented forward recovery.")
    return redact_data({"revision":ref,"findings":hits,"skipped":skipped,"coverage":"Static deployment-risk patterns; dialect, rollback and actual database compatibility require review."})
