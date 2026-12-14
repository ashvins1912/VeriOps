"""Signed default-deny manifest review of bounded synthetic observations only."""
from ipaddress import ip_address
import re
from .runtime_contracts import BehavioralTwinManifest,verify_signed_policy,exact_path,canonical
from .assurance_models import digest

def evaluate(raw,observations,*,signer,scope,policy_id,minimum_generation,now,expected_namespace,expected_container,expected_observation_count):
    doc=verify_signed_policy(raw,signer=signer,expected_scope=scope,expected_policy_id=policy_id,
                             expected_purpose="behavioral_twin",minimum_generation=minimum_generation,now=now)
    if not isinstance(doc.payload,BehavioralTwinManifest):raise ValueError("Behavioral policy required.")
    for value in (expected_namespace,expected_container):
        if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}",value):raise ValueError("Trusted runtime identity required.")
    if type(expected_observation_count) is not int or not 1<=expected_observation_count<=1000:raise ValueError("Trusted observation count required.")
    if type(observations) is not list or len(observations)>1000 or len(canonical(observations))>512*1024:raise ValueError("Observation budget.")
    policy=doc.payload
    endpoints={(e.host,e.port,e.protocol) for e in policy.outbound}
    allowed={"read":set(policy.read_paths),"write":set(policy.write_paths),"exec":set(policy.executable_paths)}
    rows=[];prior=0
    for event in observations:
        if type(event) is not dict or not {"fixture_scope","namespace","container","sequence","operation"}<=set(event) or event["fixture_scope"]!="synthetic":raise ValueError("Synthetic observation required.")
        if event["namespace"]!=expected_namespace or event["container"]!=expected_container:raise ValueError("Runtime identity mismatch.")
        seq=event["sequence"]
        if type(seq) is not int or not prior<seq<=2**53-1:raise ValueError("Invalid observation sequence.")
        gap=seq!=prior+1;prior=seq
        op=event["operation"];common={"fixture_scope","namespace","container","sequence","operation"}
        if type(op) is not str:raise ValueError("Invalid operation.")
        if op in allowed:
            if set(event)!=common|{"path","identity_verified"} or type(event["identity_verified"]) is not bool or type(event["path"]) is not str:raise ValueError("Invalid path observation.")
            value=exact_path(event["path"])
            verdict="UNKNOWN_IDENTITY" if not event["identity_verified"] else "WITHIN_DECLARED_POLICY" if value in allowed[op] else "BEHAVIORAL_DRIFT_REVIEW"
        elif op=="connect":
            if set(event)!=common|{"ip","port","protocol"} or type(event["ip"]) is not str or type(event["port"]) is not int or not 1<=event["port"]<=65535 or type(event["protocol"]) is not str or event["protocol"] not in {"tcp","udp"}:raise ValueError("Invalid endpoint observation.")
            ip=str(ip_address(event["ip"]))
            if ip!=event["ip"] or "%" in ip:raise ValueError("Canonical IP required.")
            verdict="WITHIN_DECLARED_POLICY" if (ip,event["port"],event["protocol"]) in endpoints else "UNKNOWN_DNS_BINDING" if any(e.port==event["port"] and e.protocol==event["protocol"] and not _numeric(e.host) for e in policy.outbound) else "BEHAVIORAL_DRIFT_REVIEW"
        else:raise ValueError("Unsupported observation operation.")
        body={"sequence":seq,"operation":op,"observation_sha256":digest(event),"verdict":verdict,
              "sequence_gap":gap,"confidence":"HEURISTIC_UNVERIFIED","automatic_isolation":False}
        rows.append({**body,"evidence_sha256":digest(body)})
    body={"revision":scope.revision,"policy_sha256":digest(doc.model_dump(mode="json")),"namespace":expected_namespace,
          "container":expected_container,"observations":rows,"expected_observation_count":expected_observation_count,"observed_count":len(rows),
          "complete_for_supported_scope":len(rows)==expected_observation_count and not any(r["sequence_gap"] or r["verdict"].startswith("UNKNOWN") for r in rows),
          "production_approved":False,"coverage":"Synthetic supplied namespace and file identity assertions; no kernel hooks, DNS correlation, sensor authenticity, runtime containment or quarantine."}
    return {**body,"artifact_sha256":digest(body)}

def _numeric(host):
    try:ip_address(host);return True
    except ValueError:return False
