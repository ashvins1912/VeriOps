"""Execute one built-in inert npm fixture in a disposable network-none container.

No caller-supplied packages, commands, targets, secrets, mounts or environment
variables are accepted. Pull the reviewed image separately before running.
"""
from __future__ import annotations
import hashlib
import json
import re
import subprocess
from pathlib import Path

IMAGE="node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070"
FIXTURE=r'''
const fs=require("node:fs");
const os=require("node:os");
const path=require("node:path");
const crypto=require("node:crypto");
const {execFileSync}=require("node:child_process");
const root=fs.mkdtempSync("/tmp/veriops-qa-");
const pkg=path.join(root,"package"), app=path.join(root,"app");
fs.mkdirSync(pkg); fs.mkdirSync(app);
const manifest={name:"veriops-synthetic-fixture",version:"1.0.0",scripts:{postinstall:"node hook.cjs"},files:["hook.cjs"]};
const hook='require("node:fs").writeFileSync("qa-marker.txt","synthetic-hook-ok",{flag:"wx"});';
fs.writeFileSync(path.join(pkg,"package.json"),JSON.stringify(manifest));
fs.writeFileSync(path.join(pkg,"hook.cjs"),hook);
fs.writeFileSync(path.join(app,"package.json"),JSON.stringify({name:"veriops-fixture-app",version:"1.0.0",private:true}));
fs.writeFileSync(path.join(root,"user.npmrc"),"");
fs.writeFileSync(path.join(root,"global.npmrc"),"");
const opts={timeout:20000,maxBuffer:65536,encoding:"utf8",env:{PATH:"/usr/local/bin:/usr/bin:/bin",HOME:"/tmp",npm_config_cache:path.join(root,"cache"),npm_config_offline:"true",npm_config_audit:"false",npm_config_fund:"false",npm_config_update_notifier:"false",npm_config_userconfig:path.join(root,"user.npmrc"),npm_config_globalconfig:path.join(root,"global.npmrc")}};
process.stderr.write("fixture-stage:pack\n");
const packed=JSON.parse(execFileSync("npm",["pack","--offline","--ignore-scripts","--json"],{...opts,cwd:pkg}));
if(packed.length!==1||packed[0].filename!=="veriops-synthetic-fixture-1.0.0.tgz")throw Error("unexpected package");
const archive=path.join(pkg,packed[0].filename);
const sha=crypto.createHash("sha512").update(fs.readFileSync(archive)).digest("hex");
process.stderr.write("fixture-stage:install\n");
execFileSync("npm",["install","--offline","--no-audit","--no-fund","--foreground-scripts",archive],{...opts,cwd:app});
process.stderr.write("fixture-stage:observe\n");
const marker=fs.readFileSync(path.join(app,"node_modules/veriops-synthetic-fixture/qa-marker.txt"),"utf8");
const ifaces=Object.keys(os.networkInterfaces()).sort();
if(marker!=="synthetic-hook-ok"||ifaces.some(n=>n!=="lo")||process.getuid()===0)throw Error("fixture isolation or hook control failed");
console.log(JSON.stringify({fixture:"veriops-synthetic-fixture",artifact_sha512:sha,hook_marker_observed:true,network_interfaces:ifaces,uid:process.getuid(),npm_install_exit:0}));
'''

def run(args,timeout=60):
    completed=subprocess.run(["docker",*args],check=True,capture_output=True,timeout=timeout)
    if len(completed.stdout)>65536:raise ValueError("Docker response budget exceeded")
    return completed.stdout

def evaluate(revision: str) -> dict:
    if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",revision):raise ValueError("Immutable revision required")
    image_id=run(["image","inspect","--format","{{.Id}}",IMAGE]).decode().strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}",image_id):raise ValueError("Image identity missing")
    cid=run(["create","--pull","never","--network","none","--read-only","--cap-drop","ALL",
             "--security-opt","no-new-privileges","--pids-limit","64","--memory","256m","--cpus","1",
             "--user","1000:1000","--tmpfs","/tmp:rw,nosuid,nodev,size=128m",
             "--entrypoint","node",IMAGE,"-e",FIXTURE]).decode().strip()
    if not re.fullmatch(r"[a-f0-9]{64}",cid):raise ValueError("Invalid container identity")
    try:
        config=json.loads(run(["inspect",cid]))[0]
        host=config["HostConfig"]
        if (config["Image"]!=image_id or host["NetworkMode"]!="none" or not host["ReadonlyRootfs"]
                or host["Privileged"] or host.get("Binds") or host.get("Devices") or host.get("CapAdd")
                or "ALL" not in (host.get("CapDrop") or []) or host.get("PidsLimit")!=64
                or host["Memory"]!=256*1024*1024 or not any(x.startswith("no-new-privileges") for x in host.get("SecurityOpt",[]))
                or config["Config"]["User"]!="1000:1000"
                or any(m.get("Type")!="tmpfs" for m in config.get("Mounts",[]))):
            raise ValueError("Container isolation configuration mismatch")
        try:
            raw=run(["start","-a",cid],timeout=90)
        except subprocess.CalledProcessError as exc:
            # Emit only fixed stage names, never arbitrary captured command output.
            stages=re.findall(rb"fixture-stage:(pack|install|observe)",(exc.stderr or b"")[:65536])
            stage=stages[-1].decode("ascii") if stages else "container-start"
            raise RuntimeError("Synthetic fixture failed at "+stage+"; exit="+str(exc.returncode)) from None
        observation=json.loads(raw)
        if (observation.get("hook_marker_observed") is not True or observation.get("npm_install_exit")!=0
                or observation.get("uid")!=1000 or observation.get("network_interfaces")!=["lo"]
                or observation.get("fixture")!="veriops-synthetic-fixture"
                or not re.fullmatch(r"[a-f0-9]{128}",observation.get("artifact_sha512",""))):
            raise ValueError("Invalid fixture observation")
        result={"schema_version":1,"revision":revision,"kind":"TestRunArtifact","fixture_scope":"synthetic",
                "image":IMAGE,"image_id":image_id,"fixture_program_sha256":hashlib.sha256(FIXTURE.encode()).hexdigest(),
                "network_mode":"none","read_only_root":True,"all_capabilities_dropped":True,
                "observation":observation,"production_approved":False,
                "coverage":"Inert package install in Docker; no network interfaces except loopback. Not microVM isolation, syscall monitoring or malicious-package clearance."}
        result["artifact_sha256"]=hashlib.sha256(json.dumps(result,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        return result
    finally:
        run(["rm","-f",cid],timeout=30)

if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision",required=True)
    args=parser.parse_args()
    print(json.dumps(evaluate(args.revision),sort_keys=True,indent=2))
