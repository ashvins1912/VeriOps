"""Shared authenticated HTTP client for IDE, agent, and MCP integrations."""
import json
import os
from urllib.parse import urlsplit,quote
from urllib.request import Request,build_opener,HTTPRedirectHandler
from uuid import uuid4

class RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError("Unexpected API redirect.")

class Client:
    def __init__(self,base=None,token=None):
        self.base=(base or os.environ.get("VERIOPS_API_URL","")).rstrip("/")
        self.token=token or os.environ.get("VERIOPS_API_TOKEN","")
        u=urlsplit(self.base)
        if not u.hostname or u.username or u.password or u.query or u.fragment or (u.scheme!="https" and not (u.scheme=="http" and u.hostname in {"127.0.0.1","localhost","::1"})):
            raise ValueError("Use an HTTPS API URL or loopback development URL.")
        if not self.token:
            raise ValueError("VERIOPS_API_TOKEN is required.")
    def call(self,path,body=None,key=None):
        headers={"Authorization":"Bearer "+self.token,"Accept":"application/json"}
        data=None
        if body is not None:
            data=json.dumps(body).encode()
            headers.update({"Content-Type":"application/json","Idempotency-Key":key or uuid4().hex})
        with build_opener(RejectRedirect()).open(Request(self.base+"/v1"+path,data=data,headers=headers),timeout=30) as res:
            payload=res.read(32*1024*1024+1)
        if len(payload)>32*1024*1024:
            raise ValueError("Evidence response exceeds client limit.")
        return json.loads(payload)
    def projects(self):
        return self.call("/projects")
    def scan(self,project_id,revision,key=None):
        return self.call("/runs",{"project_id":project_id,"revision":revision},key)
    def runs(self):
        return self.call("/runs")
    def run(self,run_id):
        return self.call("/runs/"+quote(run_id,safe=""))
