"""Opt-in, offline Docker test runner for reviewed test suites.

No Docker socket, home directory, repository .git metadata or credential mounts
inside the test container. This is defense in depth for trusted verification,
not a claim of adversarially trustworthy JUnit output or VM isolation.
"""
import os
import json
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from uuid import uuid4

def enabled():
    mode=os.environ.get("VERIOPS_EXECUTION_MODE","native")
    if mode not in {"native","docker"}:raise ValueError("Unsupported execution mode.")
    return mode=="docker"

def committed_source(root,ref,source):
    """Copy verified Git blobs, never checkout hooks, filters or working files."""
    from .projects import git
    from .blob_reader import tree_entries,read_batch,MAX_FILE,MAX_BYTES,BATCH_FILES,BATCH_BYTES
    from .deep_ingest import checked_path
    if type(ref) is not str or not re.fullmatch(r"[a-f0-9]{40}",ref) or git(root,"cat-file","-t",ref).strip()!=b"commit":raise ValueError("Full committed revision required.")
    seen=set();batch=[];total=0;pending=0
    def flush():
        nonlocal pending
        for name,data in read_batch(root,batch):
            target=source/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(data);target.chmod(0o644)
        batch.clear();pending=0
    for mode,kind,sha,size,raw in tree_entries(root,ref):
        name=checked_path(raw.decode("utf-8"))
        parts=Path(name).parts
        if any(p.casefold()==".git" for p in parts) or name.casefold() in seen or len(seen)>=1500:raise ValueError("Unsafe or excessive runtime source paths.")
        if mode not in {b"100644",b"100755"} or kind!=b"blob":raise ValueError("Runtime plan requires regular committed files; links/submodules refused.")
        # A reviewed source-only fixture must not contain real credential files.
        if any(p.lower() in {"secrets","credentials",".ssh"} for p in parts) or (Path(name).name.startswith(".env") and Path(name).name not in {".env.example",".env.sample",".env.template"}) or Path(name).suffix.lower() in {".pem",".key",".p12",".pfx"}:raise ValueError("Credential-like runtime source path refused.")
        count=int(size)
        if count>MAX_FILE or total+count>MAX_BYTES:raise ValueError("Runtime committed source exceeds byte budget.")
        if batch and (len(batch)>=BATCH_FILES or pending+count>BATCH_BYTES):flush()
        seen.add(name.casefold());total+=count;pending+=count;batch.append((name,sha.decode("ascii"),count))
    flush()
    if not seen:raise ValueError("Empty runtime source.")

def run_isolated(root,adapter,xml,paths=(),config=None,*,committed_ref=None):
    if adapter not in {"pytest","node","maven","gradle","playwright"}:raise ValueError("Unsupported offline adapter.")
    image=os.environ.get("VERIOPS_JVM_SANDBOX_IMAGE" if adapter in {"maven","gradle"} else "VERIOPS_TEST_SANDBOX_IMAGE","")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}",image):raise ValueError("Configure an approved local test image ID.")
    root=Path(root).resolve()
    if committed_ref is None and adapter in {"node","playwright"} and (root/"package.json").exists() and not (root/"package-lock.json").is_file():
        raise ValueError("Offline package dependencies require a reviewed lockfile.")
    browser={}
    if adapter=="playwright":
        from .playwright_adapter import validate_config
        validate_config(config or {})
        browser={key:config[key] for key in ("base_url","prepare_cmd","app_start_cmd","playwright_cmd","health_timeout","test_timeout") if key in config}
    if any(not isinstance(p,str) or not p or p.startswith(("-","/")) or "\\" in p or ".." in Path(p).parts for p in paths):raise ValueError("Invalid test selection.")
    env={k:v for k,v in os.environ.items() if k.upper() in {"PATH","HOME","USERPROFILE","SYSTEMROOT","WINDIR","TEMP","TMP","TMPDIR","LANG"}}
    endpoint=subprocess.run(["docker","context","inspect","--format","{{.Endpoints.docker.Host}}"],env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=10,check=True).stdout.strip()
    if not (endpoint.startswith("unix:///") or endpoint.startswith("npipe:////./pipe/")) or any(c.isspace() for c in endpoint):raise ValueError("Only local Docker sockets are supported.")
    docker=["docker","--host",endpoint]
    with tempfile.TemporaryDirectory(prefix="veriops-test-") as temp:
        folder=Path(temp);folder.chmod(0o755)
        source=folder/"source";source.mkdir(mode=0o755)
        if committed_ref is not None:
            committed_source(root,committed_ref,source)
            if adapter in {"node","playwright"} and (source/"package.json").exists() and not (source/"package-lock.json").is_file():raise ValueError("Offline package dependencies require a reviewed lockfile.")
        else:
            raw=subprocess.run(["git","-C",str(root),"ls-files","-z"],capture_output=True,check=True,timeout=30).stdout
            names=raw.decode("utf-8").split("\0")[:-1]
            if len(names)>10000:raise ValueError("Sandbox file count exceeds budget.")
            total=0
            for name in names:
                rel=Path(name);original=root/rel
                if rel.is_absolute() or ".." in rel.parts or ".git" in rel.parts or original.is_symlink() or any(p.is_symlink() for p in original.parents if p!=root and p.is_relative_to(root)):raise ValueError("Unsafe sandbox input.")
                if not original.exists():continue
                info=original.stat()
                if not stat.S_ISREG(info.st_mode):raise ValueError("Only regular source files are supported.")
                total+=info.st_size
                if total>100*1024*1024:raise ValueError("Sandbox source budget exceeded.")
                dest=source/rel;dest.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(original,dest);dest.chmod(0o644)
        evidence=folder/"evidence.xml";evidence.touch();evidence.chmod(0o666)
        # Fixed launcher, never interpolates source into shell commands.
        launcher=folder/"launch.py"
        shutil.copyfile(Path(__file__).parent/"sandbox_support"/"launcher.py",launcher);launcher.chmod(0o644)
        settings=folder/"settings.json";settings.write_text(json.dumps(browser),encoding="utf-8");settings.chmod(0o644)
        large=adapter in {"maven","gradle","playwright"}
        name="veriops-test-"+uuid4().hex
        args=[*docker,"run","--rm","--name",name,"--pull","never","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--pids-limit","256" if large else "128","--memory","1536m" if large else "512m","--cpus","2","--user","65534:65534","--ulimit","fsize=268435456:268435456" if adapter in {"maven","gradle"} else "fsize=8388608:8388608","--tmpfs","/tmp:rw,nosuid,nodev,size=1024m" if large else "/tmp:rw,nosuid,nodev,size=256m","--mount",f"type=bind,source={source},target=/input,readonly","--mount",f"type=bind,source={launcher},target=/launch.py,readonly","--mount",f"type=bind,source={settings},target=/settings.json,readonly","--mount",f"type=bind,source={evidence},target=/evidence.xml","--entrypoint","python",image,"-I","-B","/launch.py",adapter,*paths]
        try:
            result=subprocess.run(args,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=900 if adapter=="playwright" else 600 if large else 180)
            if not evidence.is_file() or not 0<evidence.stat().st_size<=8*1024*1024:raise ValueError("Sandbox did not produce bounded test evidence.")
            shutil.copyfile(evidence,xml)
            return result
        finally:
            subprocess.run([*docker,"rm","-f",name],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15,check=False)
