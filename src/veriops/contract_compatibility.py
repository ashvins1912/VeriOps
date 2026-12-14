"""Conservative compatibility checks on explicitly selected committed contracts."""
import json
from .tracked import tracked
from .security import redact_data
import yaml

class UniqueContractLoader(yaml.SafeLoader):
    """Reject duplicate mapping keys instead of silently dropping a contract."""
    def construct_mapping(self,node,deep=False):
        mapping={}
        for key_node,value_node in node.value:
            key=self.construct_object(key_node,deep=deep)
            try:
                if key in mapping:raise ValueError("Duplicate contract key.")
                mapping[key]=self.construct_object(value_node,deep=deep)
            except TypeError:
                raise ValueError("Unsupported contract key.") from None
        return mapping

METHODS={"get","post","put","patch","delete","head","options","trace"}
def parse(source):
    # Avoid YAML aliases, explicit tags and deep nesting; no external references.
    depth=0
    for token in yaml.scan(source):
        if isinstance(token,(yaml.tokens.AliasToken,yaml.tokens.AnchorToken,yaml.tokens.TagToken)):raise ValueError("Unsupported YAML feature.")
        if isinstance(token,(yaml.tokens.BlockMappingStartToken,yaml.tokens.BlockSequenceStartToken,yaml.tokens.FlowMappingStartToken,yaml.tokens.FlowSequenceStartToken)):depth+=1
        if isinstance(token,(yaml.tokens.BlockEndToken,yaml.tokens.FlowMappingEndToken,yaml.tokens.FlowSequenceEndToken)):depth-=1
        if depth>40:raise ValueError("Contract nesting exceeds budget.")
    value=yaml.load(source,Loader=UniqueContractLoader)
    if not isinstance(value,dict):raise ValueError("Contract object required.")
    return value

def compare(old,new):
    findings=[];unknown=[]
    def add(rule,where,description):findings.append({"rule_id":rule,"severity":"HIGH","location":where,"description":description})
    def schema(a,b,where,direction,depth=0):
        if depth>12 or not isinstance(a,dict) or not isinstance(b,dict) or any(k in x for x in (a,b) for k in ("$ref","allOf","anyOf","oneOf","not","$dynamicRef","additionalProperties","patternProperties","if","then","else","nullable","format","minimum","maximum","minLength","maxLength","pattern","minItems","maxItems")):
            if a!=b:unknown.append(where)
            return
        if a.get("type")!=b.get("type"):add("CONTRACT_TYPE",where,"Declared schema type changed; review consumer compatibility.")
        ar=set(a.get("required",[]));br=set(b.get("required",[]))
        if direction=="request" and br-ar:add("CONTRACT_REQUIRED",where,"New required request property.")
        if direction=="response" and ar-br:add("CONTRACT_REQUIRED",where,"Previously required response property no longer guaranteed.")
        ap=a.get("properties",{});bp=b.get("properties",{})
        for name in sorted(ap.keys() & bp.keys()):schema(ap[name],bp[name],where+"/"+name,direction,depth+1)
        if ap.keys()-bp.keys():add("CONTRACT_PROPERTY",where,"Previously declared response property removed." if direction=="response" else "Previously declared request property removed; review acceptance of old clients.")
        if "items" in a or "items" in b:schema(a.get("items",{}),b.get("items",{}),where+"/items",direction,depth+1)
        if "enum" in a or "enum" in b:
            if a.get("enum")!=b.get("enum"):add("CONTRACT_ENUM",where,"Enum changed; review accepted and emitted values.")
        recognized={"type","required","properties","items","enum","description","title","example","examples","default"}
        if any(a.get(k)!=b.get(k) for k in (a.keys()|b.keys())-recognized):unknown.append(where)
    def content(a,b,where,direction):
        if not isinstance(a,dict) or not isinstance(b,dict) or "$ref" in a or "$ref" in b:
            if a!=b:unknown.append(where)
            return
        ac=a.get("content",{});bc=b.get("content",{})
        if ac.keys()-bc.keys():add("CONTRACT_MEDIA",where,"Previously declared media type removed.")
        for media in sorted(ac.keys()&bc.keys()):schema(ac[media].get("schema",{}),bc[media].get("schema",{}),where+"/"+media,direction)
    if "openapi" not in old or "openapi" not in new:raise ValueError("OpenAPI documents required.")
    for path,ops in old.get("paths",{}).items():
        for method,a in ops.items():
            if method not in METHODS:continue
            where=method.upper()+" "+path;b=new.get("paths",{}).get(path,{}).get(method)
            if b is None:add("CONTRACT_ROUTE",where,"Previously declared operation removed.");continue
            if a.get("security",old.get("security",[]))!=b.get("security",new.get("security",[])):add("CONTRACT_AUTH",where,"Security requirement changed; review authentication and authorization compatibility.")
            if a.get("parameters",[])!=b.get("parameters",[]) or ops.get("parameters",[])!=new["paths"][path].get("parameters",[]):unknown.append(where+"/parameters")
            ab=a.get("requestBody",{});bb=b.get("requestBody",{})
            if bb.get("required") and not ab.get("required"):add("CONTRACT_REQUIRED",where,"Request body newly required.")
            content(ab,bb,where+"/request","request")
            for code,response in a.get("responses",{}).items():
                if code not in b.get("responses",{}):add("CONTRACT_RESPONSE",where,"Previously declared response status removed.")
                else:content(response,b["responses"][code],where+"/response/"+str(code),"response")
            if a!=b and (set(a)|set(b))-{"security","parameters","requestBody","responses","summary","description","operationId","tags","deprecated"}:unknown.append(where)
    if old.get("components")!=new.get("components"):unknown.append("components")
    return redact_data({"findings":findings,"unresolved":sorted(set(unknown)),"compatibility_proven":False,"coverage":"Direct OpenAPI operation, auth, media, type, required/property and enum changes. Unresolved references and advanced schema constraints require independent contract tests."})

def audit(root,base,ref=None):
    import re
    if not isinstance(base,str) or not re.fullmatch(r"[a-f0-9]{40}",base):raise ValueError("Full base commit SHA required.")
    select=lambda p:p.rsplit("/",1)[-1].lower() in {"openapi.json","openapi.yaml","openapi.yml","swagger.json","swagger.yaml","swagger.yml"}
    head,items,skip=tracked(root,ref,select);_,prior,oldskip=tracked(root,base,select)
    before=dict(prior);after=dict(items);results=[]
    for path in sorted(before.keys()|after.keys()):
        if path not in after:results.append({"file":path,"findings":[{"rule_id":"CONTRACT_REMOVED","severity":"HIGH","description":"Contract document removed."}],"unresolved":[]});continue
        if path not in before:continue
        try:results.append({"file":path,**compare(parse(before[path]),parse(after[path]))})
        except (ValueError,TypeError,KeyError,AttributeError,yaml.YAMLError,RecursionError):results.append({"file":path,"findings":[],"unresolved":["unsupported_or_invalid_contract"]})
    return {"revision":head,"base":base,"contracts":results,"skipped":skip+oldskip,"compatibility_proven":False}
