"""Opt-in, offline Docker test runner for reviewed pytest and Node test suites.

No Docker socket, home directory, repository .git metadata or credential mounts
inside the test container. This is defense in depth for trusted verification,
not a claim of adversarially trustworthy JUnit output or VM isolation.
"""
import os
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

def run_isolated(root,adapter,xml,paths=()):
    if adapter not in {"pytest","node"}:raise ValueError("Docker execution supports offline pytest and Node only.")
    image=os.environ.get("VERIOPS_TEST_SANDBOX_IMAGE","")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}",image):raise ValueError("Configure an approved local test image ID.")
    root=Path(root).resolve()
    if adapter=="node" and (root/"package.json").exists():raise ValueError("Offline Node sandbox does not install project dependencies.")
    if any(not isinstance(p,str) or not p or p.startswith(("-","/")) or "\\" in p or ".." in Path(p).parts for p in paths):raise ValueError("Invalid test selection.")
    env={k:v for k,v in os.environ.items() if k.upper() in {"PATH","HOME","USERPROFILE","SYSTEMROOT","WINDIR","TEMP","TMP","TMPDIR","LANG"}}
    endpoint=subprocess.run(["docker","context","inspect","--format","{{.Endpoints.docker.Host}}"],env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=10,check=True).stdout.strip()
    if not (endpoint.startswith("unix:///") or endpoint.startswith("npipe:////./pipe/")) or any(c.isspace() for c in endpoint):raise ValueError("Only local Docker sockets are supported.")
    docker=["docker","--host",endpoint]
    with tempfile.TemporaryDirectory(prefix="veriops-test-") as temp:
        folder=Path(temp);folder.chmod(0o755)
        source=folder/"source";source.mkdir(mode=0o755)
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
        launcher.write_text("""import os,shutil,subprocess,sys
shutil.copytree('/input','/tmp/work')
os.chdir('/tmp/work')
os.environ.update(HOME='/tmp',PYTHONPATH='/tmp/work/src',PYTHONDONTWRITEBYTECODE='1')
adapter=sys.argv[1]
args=[sys.executable,'-m','pytest','-q',*sys.argv[2:],'--junitxml=/evidence.xml'] if adapter=='pytest' else ['node','--test','--test-reporter=junit','--test-reporter-destination=/evidence.xml']
sys.exit(subprocess.call(args))
""",encoding="utf-8");launcher.chmod(0o644)
        name="veriops-test-"+uuid4().hex
        args=[*docker,"run","--rm","--name",name,"--pull","never","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--pids-limit","128","--memory","512m","--cpus","2","--user","65534:65534","--ulimit","fsize=8388608:8388608","--tmpfs","/tmp:rw,nosuid,nodev,size=256m","--mount",f"type=bind,source={source},target=/input,readonly","--mount",f"type=bind,source={launcher},target=/launch.py,readonly","--mount",f"type=bind,source={evidence},target=/evidence.xml","--entrypoint","python",image,"-I","-B","/launch.py",adapter,*paths]
        try:
            result=subprocess.run(args,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=180)
            if not evidence.is_file() or not 0<evidence.stat().st_size<=8*1024*1024:raise ValueError("Sandbox did not produce bounded test evidence.")
            shutil.copyfile(evidence,xml)
            return result
        finally:
            subprocess.run([*docker,"rm","-f",name],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15,check=False)
