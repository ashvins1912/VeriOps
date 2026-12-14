"""Privacy review leads; classification is by identifier, not actual personal data."""
import ast
import re
from .lineage_parsers import source_ref

def classification(name):
    key=re.sub(r"[^a-z0-9]","",name.lower())
    if key in {"password","passwordhash","secret","token","accesstoken","refreshtoken","apikey","clientsecret","otp","privatekey"}:return "AUTH_SECRET"
    if key in {"card","cardnumber","creditcard","creditcardnumber","cvv","cvc","pan","paymentcard"}:return "PCI"
    if key in {"ssn","aadhaar","aadhar","email","emailaddress","phone","phonenumber","address","dob","dateofbirth","passport","pannumber"}:return "PII"
    if key in {"tenantid","userid","internalid","internalnotes","internalstatus"}:return "INTERNAL"
    return None

def inspect_response(api,ui,emit):
    for field,node in sorted(api.items()):
        tag=classification(field)
        if not tag:continue
        if tag in {"AUTH_SECRET","PCI"} or field not in ui:
            emit("API_OVERFETCH","HIGH","Sensitive response-model field is credential/financial-classified or absent from the declared UI response type; verify actual serialization and necessity.",[node],field,classification=tag,sink="API_OVERFETCH")

def inspect_handler(path,source,handler,db,emit):
    # Direct AST references only; no interprocedural taint or sanitizer proof.
    tenant_column=next((n for k,n in db.items() if re.sub(r"[^a-z0-9]","",k.lower())=="tenantid"),None)
    for node in ast.walk(handler):
        if not isinstance(node,ast.Call):continue
        func=node.func
        method=func.attr if isinstance(func,ast.Attribute) else func.id if isinstance(func,ast.Name) else ""
        receiver=func.value.id if isinstance(func,ast.Attribute) and isinstance(func.value,ast.Name) else ""
        location=source_ref("API",path,source,node.lineno)
        if tenant_column and method in {"findById","find_by_id","get_by_id"} and len(node.args)==1 and not node.keywords:
            emit("UNSCOPED_QUERY","HIGH","ID-only repository call in a handler linked to a tenant-keyed table. Verify upstream authorization and query scoping.",[location,tenant_column],None,sink="UNSCOPED_QUERY")
        if method=="print" or (receiver in {"logger","log","logging"} and method in {"debug","info","warning","error","exception","critical"}):
            for arg in node.args:
                # Report only direct name/attribute references, not nested calls
                # that may intentionally redact values.
                name=arg.id if isinstance(arg,ast.Name) else arg.attr if isinstance(arg,ast.Attribute) else None
                tag=classification(name) if name else None
                if tag:emit("LOG_EXPOSURE","HIGH","Direct sensitive-named variable passed to logging; inspect masking and actual dataflow.",[location],name,classification=tag,sink="LOG_EXPOSURE")
