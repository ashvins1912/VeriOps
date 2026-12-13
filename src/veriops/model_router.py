"""Operator-owned provider binding and measured recommendation, not auto-disclosure."""
import os
import math

def bind_profile(profile,endpoint,model,key,driver,resolve):
    default=resolve(driver,endpoint,model)
    if not profile:return endpoint,model,key,default
    selected=resolve(profile["driver"],endpoint,profile["model"])
    if selected==default:
        return endpoint,profile["model"],key,selected
    prefix="VERIOPS_AI_"+selected.upper()
    if selected=="bedrock":
        if os.environ.get(prefix+"_ENABLED")!="1":raise ValueError("Bedrock profile requires explicit operator enablement.")
        return "",profile["model"],None,selected
    separate=os.environ.get(prefix+"_BASE_URL","")
    if not separate:raise ValueError("Provider override requires a separately configured endpoint and credential.")
    return separate,profile["model"],os.environ.get(prefix+"_API_KEY"),selected

def recommend(records,task,local_only=False):
    """Comparable operator-supplied evaluation summaries; no inference or key lookup."""
    if not isinstance(records,list) or len(records)>100:raise ValueError("Bounded evaluation records required.")
    eligible=[]
    for row in records:
        if row.get("task")!=task or row.get("approved") is not True or (local_only and row.get("local") is not True):continue
        n=row.get("samples");passed=row.get("passed");latency=row.get("p95_ms")
        if type(n) is not int or n<20 or type(passed) is not int or not 0<=passed<=n or type(latency) not in (float,int) or not math.isfinite(latency) or latency<=0:continue
        # Wilson lower bound avoids favoring small, lucky samples.
        p=passed/n;z=1.96
        lower=(p+z*z/(2*n)-z*math.sqrt((p*(1-p)+z*z/(4*n))/n))/(1+z*z/n)
        eligible.append({"driver":row["driver"],"model":row["model"],"samples":n,"passed":passed,"lower_bound":round(lower,6),"p95_ms":latency})
    eligible.sort(key=lambda x:(-x["lower_bound"],x["p95_ms"],x["driver"],x["model"]))
    return {"recommended":eligible[0] if eligible else None,"eligible":eligible,"methodology":"Comparable task evaluations, approved disclosure scope, Wilson lower bound then measured p95. Recommendation only; no automatic requests."}
