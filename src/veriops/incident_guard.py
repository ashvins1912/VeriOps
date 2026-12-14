"""Incident evidence plan. No fabricated RED reproduction or GREEN patch."""
import re
from .tracked import tracked
from .security import redact_data
def incident_guard(root,incident,ref=None):
    if not isinstance(incident,str) or not 1<=len(incident)<=100000:raise ValueError("Bounded incident description required.")
    ref,items,skipped=tracked(root,ref=ref,select=lambda p:p.endswith((".py",".java",".ts",".js",".tsx",".kt")))
    refs=[]
    for path,_ in items:
        if path in incident or re.search(r"(?<![\w.])"+re.escape(path.rsplit("/",1)[-1])+r":\d+",incident):
            refs.append(path)
    return redact_data({"revision":ref,"status":"REPRODUCTION_REQUIRED","candidate_files":refs[:20],"steps":["Review source locations against the incident and reproduce the exact failure in a committed test.","Add assertions for adjacent successful behavior and side effects.","Record the exact RED test identifiers; generate a minimal candidate via the existing trusted proposal workflow.","Run the isolated RED/PATCH/GREEN pipeline and export only verified evidence."],"red_test":None,"verified_patch":None,"skipped":skipped})
