"""Readiness diagnostics; no repository code, secrets or automatic installation."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tomllib
import re
from urllib.parse import urlsplit

def check_command(name,args,fix):
    exe=shutil.which(name)
    if not exe:
        return {"status":"missing","fix":fix}
    try:
        result=subprocess.run([exe,*args],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=5,env={k:v for k,v in os.environ.items() if k.upper() in {"PATH","HOME","SYSTEMROOT","WINDIR","LANG","LC_ALL"}})
        return {"status":"ready" if result.returncode==0 else "unavailable","version":result.stdout.splitlines()[0][:120] if result.returncode==0 and result.stdout else None,"fix":fix}
    except (OSError,subprocess.SubprocessError):
        return {"status":"unavailable","fix":fix}

def mcp_registration(root):
    candidates={"codex":Path.home()/".codex/config.toml","cursor_user":Path.home()/".cursor/mcp.json","cursor_workspace":root/".cursor/mcp.json","vscode_workspace":root/".vscode/mcp.json"}
    result={}
    for name,path in candidates.items():
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size>1024*1024:
                result[name]="not_detected"
                continue
            data=tomllib.loads(path.read_text()) if path.suffix==".toml" else json.loads(path.read_text())
            entries=data.get("mcp_servers",data.get("mcpServers",data.get("servers",{})))
            result[name]="entry_detected" if isinstance(entries,dict) and "veriops" in entries else "not_detected"
        except (OSError,ValueError,AttributeError):
            result[name]="unreadable"
    return result

def browser_cache():
    locations=[Path.home()/".cache/ms-playwright",Path.home()/"Library/Caches/ms-playwright"]
    if os.environ.get("LOCALAPPDATA"):
        locations.append(Path(os.environ["LOCALAPPDATA"])/"ms-playwright")
    override=os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
    if override and override!="0":
        locations.insert(0,Path(override))
    return "cache_detected" if any(p.is_dir() and any(p.glob("chromium*")) for p in locations) else "not_detected"

def diagnose(root=".",probe_provider=False):
    root=Path(root).resolve()
    checks={
        "python":{"status":"ready" if sys.version_info>=(3,11) else "missing","version":sys.version.split()[0],"fix":"Install Python 3.11+"},
        "git":check_command("git",["--version"],"Install Git."),
        "node":check_command("node",["--version"],"Install Node.js 22.12+."),
        "docker":check_command("docker",["--version"],"Install Docker; verify daemon and isolated runtime separately."),
        "podman":check_command("podman",["--version"],"Install Podman; verify runtime isolation separately."),
        "semgrep":check_command("semgrep",["--version"],"Install Semgrep in a reviewed tool environment."),
        "mcp":{"status":"ready" if importlib.util.find_spec("mcp") else "missing","registration":"not_verified","fix":"python -m pip install -e '.[mcp]' ; configure your MCP client per README."},
    }
    from .deep_native import readiness
    native=readiness()
    checks["deep_native"]={"status":"ready" if native["bundled_ready"] else "unavailable","version":native["tree_sitter_version"],"fix":"Rebuild the API/worker image or install the reviewed deep-native extra; run veriops deep-doctor.","details":native}
    node=checks["node"]
    version=re.match(r"v?(\d+)\.(\d+)",node.get("version") or "")
    if version and tuple(map(int,version.groups()))<(22,12):
        node["status"]="upgrade_required"
    checks["mcp"]["client_configurations"]=mcp_registration(root)
    for runtime in ("docker","podman"):
        checks[runtime]["sandbox_isolation"]="not_verified"
    package=root/"frontend/node_modules/@playwright/test/package.json"
    checks["playwright"]={"status":"ready" if package.is_file() else "missing","browser_installation":browser_cache(),"fix":"npm --prefix frontend install; cd frontend && npx playwright install chromium"}
    endpoint=os.environ.get("VERIOPS_AI_BASE_URL")
    checks["ai_provider"]={"status":"configured" if endpoint and os.environ.get("VERIOPS_AI_MODEL") else "not_configured","reachability":"not_probed","fix":"Set VERIOPS_AI_BASE_URL and VERIOPS_AI_MODEL; configure credentials locally."}
    if probe_provider and endpoint:
        try:
            parsed=urlsplit(endpoint)
            if parsed.username or parsed.password or parsed.query or parsed.fragment or not parsed.hostname or (parsed.scheme!="https" and not(parsed.scheme=="http" and parsed.hostname in {"127.0.0.1","localhost","::1"})):
                raise ValueError()
            with socket.create_connection((parsed.hostname,parsed.port or (443 if parsed.scheme=="https" else 80)),timeout=3) as connection:
                if parsed.scheme=="https":
                    with ssl.create_default_context().wrap_socket(connection,server_hostname=parsed.hostname):
                        pass
            checks["ai_provider"]["reachability"]="transport_reachable"
        except (OSError,ValueError):
            checks["ai_provider"]["reachability"]="unavailable"
    return {"checks":checks,"note":"Optional tools are not mandatory. Installed CLI does not certify sandbox isolation, browser binaries, model inference or IDE registration."}

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",default=".")
    parser.add_argument("--json",action="store_true")
    parser.add_argument("--probe-provider",action="store_true",help="Probe configured endpoint transport only; no token or source.")
    args=parser.parse_args(argv)
    result=diagnose(args.root,args.probe_provider)
    if args.json:
        print(json.dumps(result,indent=2))
    else:
        for name,item in result["checks"].items():
            print(f"{name}: {item['status']}"+(f" ({item['version']})" if item.get("version") else "")+" — "+item["fix"])
        print(result["note"])
    return 0

if __name__=="__main__":
    raise SystemExit(main())
