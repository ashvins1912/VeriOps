"""CI source policy checks; not proof of dependency or production trust."""
import argparse
import re
from pathlib import Path

import yaml

PIN=re.compile(r"[^@\s]+@[0-9a-f]{40}")
IMAGE=re.compile(r"[^@\s]+@sha256:[0-9a-f]{64}")

def require_image(value,location):
    if not isinstance(value,str) or not IMAGE.fullmatch(value):
        raise ValueError("Unpinned container image: "+location)

def check_images(root):
    root=Path(root)
    count=0
    for path in (root/"Dockerfile",root/"docker"/"sandbox-jvm.Dockerfile"):
        stages=set()
        for line in path.read_text(encoding="utf-8").splitlines():
            parts=line.split()
            if not parts or parts[0].upper()!="FROM":continue
            parts=[part for part in parts[1:] if not part.startswith("--")]
            if not parts:raise ValueError("Missing Dockerfile image")
            if parts[0] not in stages and parts[0]!="scratch":
                require_image(parts[0],path.name)
                count+=1
            if len(parts)==3 and parts[1].upper()=="AS":stages.add(parts[2])
    compose=yaml.safe_load((root/"compose.qa.yml").read_text(encoding="utf-8"))
    for name,service in compose["services"].items():
        if "image" in service and "build" not in service:
            require_image(service["image"],"compose.qa.yml/"+name)
            count+=1
    if not count:raise ValueError("No immutable container bases found.")
    return count

def check(root):
    root=Path(root)
    count=0
    directory=root/".github"/"workflows"
    for path in sorted([*directory.glob("*.yml"),*directory.glob("*.yaml")]):
        workflow=yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(workflow,dict) or not isinstance(workflow.get("jobs"),dict):
            raise ValueError("Invalid workflow: "+path.name)
        if workflow.get("permissions")!={"contents":"read"}:
            raise ValueError("Read-only workflow permissions required: "+path.name)
        events=workflow.get("on",workflow.get(True,{}))
        names={events} if isinstance(events,str) else set(events) if isinstance(events,(dict,list)) else set()
        if names&{"pull_request_target","workflow_run"}:
            raise ValueError("Privileged cross-trust workflow trigger: "+path.name)
        if path.name in {"supply-chain-security-qa.yml","dependency-advisory-qa.yml"}:
            if not isinstance(events,dict) or not {"push","pull_request"}<=set(events):
                raise ValueError("Security workflows must run on push and PR.")
            for event in ("push","pull_request"):
                config=events[event]
                if config is not None and (not isinstance(config,dict) or set(config)&{"paths","paths-ignore"}):
                    raise ValueError("Security workflow path filter can bypass acceptance.")
            pr=events["pull_request"]
            if not isinstance(pr,dict) or set(pr)!={"types"} or set(pr["types"])!={"opened","synchronize","reopened","ready_for_review"}:
                raise ValueError("All candidate PR security events required.")
        for name,job in workflow["jobs"].items():
            permissions=job.get("permissions",{"contents":"read"})
            allowed={"contents":"read","packages":"read"} if path.name=="ci.yml" and name=="docker-local" else {"contents":"read"}
            if path.name=="prepare-jvm-fixture.yml" and name=="prepare":
                if not isinstance(events,dict) or set(events)!={"workflow_dispatch"} or job.get("if")!="github.ref == 'refs/heads/main'" or job.get("environment")!="fixture-release":
                    raise ValueError("Fixture publication must remain manually gated on main.")
                allowed={"contents":"read","packages":"write"}
            if not isinstance(permissions,dict) or any(allowed.get(key)!=value for key,value in permissions.items()):
                raise ValueError("Unapproved job permissions: "+path.name+"/"+name)
            container=job.get("container")
            if container is not None:
                require_image(container.get("image") if isinstance(container,dict) else container,path.name+"/"+name)
            for service,value in job.get("services",{}).items():
                require_image(value.get("image"),path.name+"/"+name+"/"+service)
            if job.get("uses"):
                if not PIN.fullmatch(job["uses"]):
                    raise ValueError("Unpinned reusable workflow: "+name)
                count+=1
            for step in job.get("steps",[]):
                action=step.get("uses")
                if action is None:continue
                if not isinstance(action,str) or not PIN.fullmatch(action):
                    raise ValueError("Unpinned action: "+path.name)
                count+=1
                if action.startswith("actions/checkout@"):
                    options=step.get("with",{})
                    if options.get("persist-credentials") is not False:
                        raise ValueError("Checkout credentials persisted: "+path.name)
                    if set(options)&{"token","ssh-key","repository","ref"}:
                        raise ValueError("Unapproved checkout trust override: "+path.name)
    if not count:raise ValueError("No pinned workflow dependencies found.")
    return count

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",default=".")
    args=parser.parse_args()
    print(f"Verified {check(args.root)} immutable workflow references and {check_images(args.root)} pinned container bases.")
