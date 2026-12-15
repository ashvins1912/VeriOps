"""Requirement traceability: explicit AC identifiers, never infer test success."""
import re
import os
import json
import base64
from urllib.parse import urlsplit,quote
from urllib.request import Request,build_opener,ProxyHandler
from .ai_providers import NoRedirect
from .tracked import tracked
from .projects import inventory
from .security import redact_data

def jira_spec(issue,token=None):
    if not re.fullmatch(r"[A-Z][A-Z0-9_]{0,30}-[0-9]{1,12}",issue):raise ValueError("Invalid issue key.")
    endpoint=os.environ.get("JIRA_BASE_URL","");parsed=urlsplit(endpoint)
    if parsed.scheme!="https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:raise ValueError("Configure approved HTTPS Jira base URL.")
    token=token or os.environ.get("JIRA_API_TOKEN")
    if not token:raise ValueError("Jira credential required.")
    email=os.environ.get("JIRA_EMAIL")
    auth="Basic "+base64.b64encode((email+":"+token).encode()).decode() if email else "Bearer "+token
    try:
        with build_opener(ProxyHandler({}),NoRedirect()).open(Request(endpoint.rstrip("/")+"/rest/api/2/issue/"+quote(issue,safe="")+"?fields=description",headers={"Authorization":auth,"Accept":"application/json"}),timeout=20) as res:
            raw=res.read(256001)
        if len(raw)>256000:raise ValueError()
        desc=json.loads(raw)["fields"]["description"]
        if not isinstance(desc,str):raise ValueError()
        return desc
    except Exception:raise ValueError("Jira retrieval unavailable; use an offline spec or review credentials.") from None

def verify_requirements(root,spec,ref=None):
    if not isinstance(spec,str) or not 1<=len(spec)<=100000:raise ValueError("Bounded acceptance criteria required.")
    matches=re.findall(r"(?im)^[ \t]*(?:[-*][ \t]*)?(AC-[0-9]{1,5})\b[ \t]*[:.)-]?[ \t]*(.*)$",spec)
    criteria={}
    for ident,description in matches:
        ident="AC-"+str(int(ident.split("-")[1]))
        description=description.strip()
        if ident in criteria or ident=="AC-0" or not description:
            raise ValueError("Unique nonempty acceptance criteria required.")
        criteria[ident]=description
    if not criteria or len(criteria)>100:raise ValueError("Use explicit AC-1, AC-2 acceptance criteria.")
    ref,items,skipped=tracked(root,ref=ref,select=lambda p:p.endswith((".py",".js",".ts",".tsx",".jsx",".java",".kt",".sql")))
    snap=inventory(root,ref)
    blockers=sum(v["severity"] in {"BLOCKER","HIGH"} for v in snap["policy_violations"])
    results=[]
    for ac,description in criteria.items():
        impl=[];tests=[]
        for path,text in items:
            for m in re.finditer(r"(?<![\w-])"+re.escape(ac)+r"(?![\w-])",text,re.I):
                row={"file":path,"line":text.count("\n",0,m.start())+1}
                (tests if re.search(r"(^|/)(?:tests?|e2e)/|(?:test_|\.test\.|\.spec\.)",path) else impl).append(row)
        impl=list({(v["file"],v["line"]):v for v in impl}.values())
        tests=list({(v["file"],v["line"]):v for v in tests}.values())
        status="MISSING_IMPLEMENTATION" if not impl else "MISSING_TEST" if not tests else "PARTIAL"
        results.append({"id":ac,"requirement":description,"status":status,"implementation_reference_count":len(impl),"test_reference_count":len(tests),"omitted_references":max(0,len(impl)-100)+max(0,len(tests)-100),"implementation_references":impl[:100],"test_references":tests[:100],"verification":"References are not semantic implementation or executed test proof.","next_step":"Review linked source and execute deterministic AC-specific tests; resolve blocking policy leads."})
    return redact_data({"revision":ref,"criteria":results,"blocking_policy_leads":blockers,"skipped":skipped,"satisfied":0})
