"""Explicit flat producer/consumer declarations across committed workspace manifests."""
import json
import re
from .tracked import tracked
from .security import redact_data
PROTOCOLS={"kafka","rabbitmq","grpc","graphql","http"}
def read_contracts(root,ref=None):
    ref,items,skipped=tracked(root,ref=ref,select=lambda p:p=="veriops-contracts.json")
    if not items:return ref,[],False
    try:
        data=json.loads(items[0][1])
        if not isinstance(data,list) or len(data)>100:raise ValueError()
        for row in data:
            if not isinstance(row,dict) or set(row)!={"protocol","name","role","fields","required"} or row["protocol"] not in PROTOCOLS or row["role"] not in {"producer","consumer"} or not isinstance(row["name"],str) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,200}",row["name"]):raise ValueError()
            fields=row["fields"];required=row["required"]
            if not isinstance(fields,dict) or len(fields)>100 or any(not re.fullmatch(r"[A-Za-z0-9_]{1,100}",k) or v not in {"string","integer","number","boolean","object","array"} for k,v in fields.items()) or not isinstance(required,list) or any(not isinstance(k,str) or k not in fields for k in required):raise ValueError()
        return ref,data,not skipped
    except (ValueError,TypeError,KeyError):return ref,[],False

def compare_workspace(registry,ids,revisions_by_project=None):
    entries=[];coverage={};revisions={};findings=[];edges=[]
    for ident in ids:
        ref,rows,complete=read_contracts(registry.get(ident)["root"],ref=revisions_by_project[ident] if revisions_by_project is not None else None)
        revisions[ident]=ref;coverage[ident]=complete
        entries.extend({**row,"project":ident} for row in rows)
    for consumer in (x for x in entries if x["role"]=="consumer"):
        producers=[x for x in entries if x["role"]=="producer" and (x["name"],x["protocol"])==(consumer["name"],consumer["protocol"])]
        def lead(rule,description,producer=None):
            findings.append({"rule_id":rule,"severity":"HIGH" if producer else "MEDIUM","file":"veriops-contracts.json","project":consumer["project"],"contract":consumer["name"],"provider":producer["project"] if producer else None,"description":description})
        if len(producers)!=1:
            lead("CONTRACT_OWNER","Exactly one declared producer was not resolved; confirm workspace ownership.")
            continue
        provider=producers[0]
        edges.append({"from":provider["project"],"to":consumer["project"],"protocol":consumer["protocol"],"contract":consumer["name"]})
        if set(consumer["required"])-set(provider["required"]):lead("CONTRACT_REQUIRED","Consumer requires fields not guaranteed by producer.",provider)
        if any(k in provider["fields"] and v!=provider["fields"][k] for k,v in consumer["fields"].items()):lead("CONTRACT_TYPE","Declared producer/consumer field types differ.",provider)
    return redact_data({"revisions":revisions,"manifest_coverage":coverage,"edges":edges,"findings":findings,"compatibility_proven":False,"coverage":"Explicit flat field contracts only; declarations are not verified against actual Kafka schemas, protobuf, GraphQL SDL or runtime traffic."})
