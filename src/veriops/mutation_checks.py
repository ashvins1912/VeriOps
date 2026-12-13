"""Fixed negative controls for the existing narrow Python repair harness."""
def controls(source,candidate,original):
    name=candidate["parameter"]
    # All variants are derived from the already validated simple function.
    # Original is a known RED control. Removing the literal append must fail
    # independent characterization, as must replacing the return value.
    lines=source.splitlines(keepends=True)
    append=next((i for i,l in enumerate(lines) if l.startswith("    "+name+".append(")),None)
    ret=next((i for i,l in enumerate(lines) if l.strip()=="return "+name),None)
    if append is None or ret is None:raise ValueError("Unsupported mutation scope.")
    a=lines.copy();a[append]="    pass\n"
    b=lines.copy();b[ret]="    return []\n"
    return [("shared_default",original),("missing_append","".join(a)),("wrong_return","".join(b))]

def check_mutations(source,candidate,original,execute):
    outcomes=[]
    for name,mutant in controls(source,candidate,original):
        code=execute(mutant)
        expected=17 if name=="shared_default" else 1
        outcomes.append({"id":name,"status":"killed" if code==expected else "survived" if code==0 else "unavailable"})
    killed=sum(x["status"]=="killed" for x in outcomes)
    return {"killed":killed,"total":len(outcomes),"score":killed/len(outcomes),"complete":all(x["status"]!="unavailable" for x in outcomes),"outcomes":outcomes}
