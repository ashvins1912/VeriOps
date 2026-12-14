"""CI source policy checks; not proof of dependency or production trust."""
import argparse
import re
from pathlib import Path

import yaml

PIN=re.compile(r"[^@\s]+@[0-9a-f]{40}")

def check(root):
    root=Path(root)
    count=0
    for path in sorted((root/".github"/"workflows").glob("*.yml")):
        workflow=yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(workflow,dict) or not isinstance(workflow.get("jobs"),dict):
            raise ValueError("Invalid workflow: "+path.name)
        if workflow.get("permissions")!={"contents":"read"}:
            raise ValueError("Read-only workflow permissions required: "+path.name)
        for name,job in workflow["jobs"].items():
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
                if action.startswith("actions/checkout@") and step.get("with",{}).get("persist-credentials") is not False:
                    raise ValueError("Checkout credentials persisted: "+path.name)
    if not count:raise ValueError("No pinned workflow dependencies found.")
    return count

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",default=".")
    args=parser.parse_args()
    print(f"Verified {check(args.root)} immutable workflow references.")
