"""Local Git connector. Network operations are constrained to validated, pinned origins."""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import os
from pathlib import Path
import re
import select
import signal
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
from urllib.parse import urlsplit, urlunsplit
from .security import assert_within_base,redact_secrets
from .askpass import askpass_env
from .process_tree import spawn_process,terminate_process_tree

DEFAULT_HOSTS={"github.com","gitlab.com","bitbucket.org"}
PROVIDERS={
    "github":("GitHub","x-access-token","Fine-grained PAT: Contents read"),
    "gitlab":("GitLab","oauth2","Project access token: read_repository"),
    "bitbucket":("Bitbucket","x-token-auth","Repository access token: repository read"),
    "generic_git":("Custom Git","git","Read-only HTTPS Git credential"),
}
PROJECT_ID=re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{1,62}")
HOST=re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
SEGMENT=re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,199}")

class GitFailure(RuntimeError):
    pass

class GitConflict(RuntimeError):
    pass

@dataclass(frozen=True)
class Remote:
    url:str
    host:str
    port:int
    scheme:str
    provider:str
    addresses:tuple

def explicit_hosts():
    return {v.strip().lower() for v in os.environ.get("VERIOPS_ALLOWED_GIT_HOSTS","").split(",") if v.strip()}

def allowed_hosts():
    hosts=DEFAULT_HOSTS|explicit_hosts()
    if any(not HOST.fullmatch(h) for h in hosts):
        raise ValueError("Invalid configured Git host allowlist.")
    return hosts

RFC1918=tuple(ipaddress.ip_network(v) for v in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
def private_networks():
    networks=[]
    for value in os.environ.get("VERIOPS_PRIVATE_GIT_CIDRS","").split(","):
        if not value.strip():
            continue
        net=ipaddress.ip_network(value.strip(),strict=True)
        if net.version!=4 or not any(net.subnet_of(parent) for parent in RFC1918):
            raise ValueError("Private Git CIDRs must be explicit RFC1918 subnets.")
        networks.append(net)
    return networks

def approved_addresses(host,addresses):
    networks=private_networks()
    ips=[ipaddress.ip_address(a) for a in addresses]
    if all(public_ip(a) for a in addresses):
        return True
    if host not in explicit_hosts():
        return False
    if all(ip.is_loopback for ip in ips):
        return os.environ.get("VERIOPS_ALLOW_LOOPBACK_GIT")=="1"
    # Do not permit mixed public/private answers, link-local, metadata, ULA,
    # IPv4-mapped or other special-use addresses.
    return bool(networks) and all(ip.version==4 and any(ip in net for net in networks) for ip in ips)

def providers():
    return {"providers":[{"id":k,"name":v[0],"auth_hint":v[2]} for k,v in PROVIDERS.items()],"allowed_hosts":sorted(allowed_hosts()),"allow_insecure_http":os.environ.get("VERIOPS_ALLOW_INSECURE_HTTP_GIT")=="1","private_git_enabled":bool(private_networks()),"loopback_test_enabled":os.environ.get("VERIOPS_ALLOW_LOOPBACK_GIT")=="1","credential_hygiene":"Short-lived memory-only askpass broker; no token in Git environment or helper files. Host swap, same-user processes, OS permissions and memory copies remain host security concerns."}

def validate_project_id(value):
    if not isinstance(value,str) or not PROJECT_ID.fullmatch(value):
        raise ValueError("Project ID must be 2–63 ASCII letters, numbers, dots, underscores or hyphens, starting with a letter or number.")
    return value

def validate_branch(value):
    if value is None or value=="":
        return None
    if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z0-9._/-]{1,128}",value) or value.startswith(("-","/")) or value.endswith(("/",".")) or ".." in value or any(not p or p.startswith(".") or p.endswith(".lock") for p in value.split("/")):
        raise ValueError("Invalid branch name.")
    return value

def public_ip(value):
    ip=ipaddress.ip_address(value)
    if ip.version==6 and (ip in ipaddress.ip_network("64:ff9b::/96") or ip in ipaddress.ip_network("64:ff9b:1::/48") or ip.is_site_local):
        return False
    return ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified or getattr(ip,"ipv4_mapped",None) or getattr(ip,"sixtofour",None) or getattr(ip,"teredo",None))

def detect_provider(host):
    if host=="github.com" or host.endswith(".ghe.com"):
        return "github"
    if host=="gitlab.com" or "gitlab" in host.split("."):
        return "gitlab"
    if host=="bitbucket.org":
        return "bitbucket"
    return "generic_git"

def validate_remote(value,provider="auto",resolver=None):
    if not isinstance(value,str) or not 1<=len(value)<=2048 or not value.isascii() or re.search(r"[\x00-\x20\x7f\\%<>{}|;!$()]",value):
        raise ValueError("Use a clean HTTPS repository URL without credentials or special characters.")
    try:
        p=urlsplit(value)
        host=p.hostname
        port=p.port if p.port is not None else (443 if p.scheme=="https" else 80)
        if not port:
            raise ValueError('Invalid port.')
    except ValueError:
        raise ValueError("Invalid Git URL.") from None
    if p.scheme!="https" and not (p.scheme=="http" and os.environ.get("VERIOPS_ALLOW_INSECURE_HTTP_GIT")=="1"):
        raise ValueError("HTTPS Git URLs are required.")
    if not host or not HOST.fullmatch(host) or p.username is not None or p.password is not None or p.query or p.fragment or "?" in value or "#" in value or host not in allowed_hosts():
        raise ValueError("Git host is not allowed, or URL contains credentials/query/fragment.")
    # DNS names only; even explicitly allowlisted IP literals cannot bypass the boundary.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("IP-literal Git hosts are not permitted.")
    if (host.endswith((".localhost",".local",".internal")) or host=="localhost") and host not in explicit_hosts():
        raise ValueError("Local Git hosts are not permitted.")
    parts=p.path.rstrip("/").split("/")[1:]
    if len(parts)<2 or any(not SEGMENT.fullmatch(v) or ".." in v for v in parts):
        raise ValueError("Enter a canonical repository URL (owner/repository or namespace/repository).")
    inferred=detect_provider(host)
    if not isinstance(provider,str) or provider not in {"auto",*PROVIDERS}:
        raise ValueError("Unknown Git provider.")
    if provider!="auto" and inferred!="generic_git" and provider!=inferred:
        raise ValueError("Selected provider does not match the Git host.")
    provider=inferred if provider=="auto" else provider
    try:
        answers=(resolver or socket.getaddrinfo)(host,port,type=socket.SOCK_STREAM)
        addresses=tuple(dict.fromkeys(str(ipaddress.ip_address(a[4][0])) for a in answers))
        if not addresses or len(addresses)>32 or not approved_addresses(host,addresses):
            raise ValueError("Git host resolves to a prohibited network address.")
    except (OSError,ValueError):
        raise ValueError("Git host DNS is unavailable or resolves to a prohibited network address.") from None
    origin=host+(":"+str(port) if port!=(443 if p.scheme=="https" else 80) else "")
    return Remote(urlunsplit((p.scheme,origin,"/"+"/".join(parts),"","")),host,port,p.scheme,provider,addresses)

def scrub(message,secrets=()):
    result=redact_secrets(str(message))
    for secret in sorted((s for s in secrets if s),key=len,reverse=True):
        result=result.replace(secret,"[REDACTED]")
    result=re.sub(r"(?i)(authorization\s*:\s*(?:basic|bearer)\s+)\S+",r"\1[REDACTED]",result)
    return result

class OriginProxy(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
    def __init__(self,remote):
        self.remote=remote
        super().__init__(("127.0.0.1",0),ProxyHandler)

class ProxyHandler(socketserver.StreamRequestHandler):
    # HTTPS uses CONNECT, preserving Git/libcurl's end-to-end TLS hostname verification.
    # Dev HTTP forwards only to the pinned origin. No request or credential logging.
    def handle(self):
        self.connection.settimeout(15)
        remote=self.server.remote
        upstream=None
        try:
            first=self.rfile.readline(8193)
            if len(first)>8192:
                return
            method,target,version=first.decode("ascii").strip().split(" ")
            headers=[]; size=0
            while True:
                line=self.rfile.readline(8193)
                size+=len(line)
                if not line or size>65536 or len(line)>8192:
                    return
                if line in (b"\r\n",b"\n"):
                    break
                headers.append(line)
            authority=f"{remote.host}:{remote.port}"
            if method=="CONNECT":
                if remote.scheme!="https" or target.lower()!=authority:
                    self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                    return
            else:
                p=urlsplit(target)
                if remote.scheme!="http" or p.scheme!="http" or p.hostname!=remote.host or (p.port or 80)!=remote.port or p.username or p.password or method not in {"GET","POST","HEAD"}:
                    self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                    return
            for address in remote.addresses:
                try:
                    # Numeric IP only; no second hostname lookup.
                    upstream=socket.create_connection((address,remote.port),timeout=10)
                    break
                except OSError:
                    continue
            if upstream is None:
                return
            if method=="CONNECT":
                self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            else:
                target=p.path or "/"
                if p.query:
                    target+="?"+p.query
                filtered=[h for h in headers if h.split(b":",1)[0].lower() not in {b"proxy-connection",b"proxy-authorization",b"connection",b"host"}]
                upstream.sendall(f"{method} {target} {version}\r\nHost: {authority}\r\nConnection: close\r\n".encode()+b"".join(filtered)+b"\r\n")
            # Buffered reader may have read ahead. Use unbuffered socket reads instead.
            self.connection.settimeout(30)
            upstream.settimeout(30)
            while True:
                ready,_,_=select.select([self.connection,upstream],[],[],60)
                if not ready:
                    break
                for src in ready:
                    data=src.recv(65536)
                    if not data:
                        return
                    (upstream if src is self.connection else self.connection).sendall(data)
        except (OSError,ValueError,UnicodeError):
            pass
        finally:
            if upstream:
                upstream.close()
    rbufsize=0

@contextmanager
def proxy_for(remote):
    with OriginProxy(remote) as server:
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.05},daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_address[1]}"
        finally:
            server.shutdown()
            thread.join(timeout=2)

def clean_env():
    # No inherited Git settings, credential helpers, trace variables, proxy overrides or API tokens.
    allow={"PATH","SYSTEMROOT","WINDIR","TEMP","TMP","TMPDIR","LANG","LC_ALL","SSL_CERT_FILE","SSL_CERT_DIR"}
    env={k:v for k,v in os.environ.items() if k.upper() in allow}
    env.update(LC_ALL="C",GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT="0",GIT_ASKPASS="",GIT_LFS_SKIP_SMUDGE="1",GIT_ALLOW_PROTOCOL="https:http",GIT_PROTOCOL_FROM_USER="0")
    return env

def settings(env,values):
    env["GIT_CONFIG_COUNT"]=str(len(values))
    for i,(key,value) in enumerate(values):
        env[f"GIT_CONFIG_KEY_{i}"]=key
        env[f"GIT_CONFIG_VALUE_{i}"]=value
    return env

HARDEN=[("protocol.file.allow","never"),("protocol.ext.allow","never"),("core.symlinks","false"),("core.hooksPath",os.devnull),("credential.helper",""),("http.followRedirects","false"),("http.sslVerify","true"),("http.saveCookies","false"),("fetch.recurseSubmodules","false"),("submodule.recurse","false"),("gc.auto","0"),("maintenance.auto","false")]

def git_call(args,env=None,cwd=None,timeout=180):
    process=None
    try:
        process=spawn_process(["git",*args],cwd=cwd,env=env or settings(clean_env(),HARDEN),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        stdout,_=process.communicate(timeout=timeout)
        if process.returncode:
            raise GitFailure("Git operation failed. Check repository access, branch, token scope and connectivity.")
        if len(stdout)>8*1024*1024:
            raise GitFailure("Git response exceeded limit.")
        return stdout.decode("utf-8",errors="replace").strip()
    except (OSError,subprocess.SubprocessError):
        raise GitFailure("Git operation unavailable or timed out.") from None
    finally:
        if process is not None:
            terminate_process_tree(process)

def credentials(remote,token,username):
    if token is None or token=="":
        if username not in (None,""):
            raise ValueError("Username requires an access token.")
        return None
    if remote.scheme!="https":
        raise ValueError("Credentials are not permitted over insecure HTTP.")
    if not isinstance(token,str) or not 1<=len(token)<=4096 or not token.isascii() or any(c.isspace() or ord(c)<33 or ord(c)==127 for c in token):
        raise ValueError("Invalid access token.")
    if token in remote.url:
        raise ValueError("Do not embed credentials in repository URLs.")
    user=PROVIDERS[remote.provider][1] if username in (None,"") else username
    if not isinstance(user,str) or not re.fullmatch(r"[A-Za-z0-9_.@+-]{1,200}",user):
        raise ValueError("Invalid Git username.")
    return user

def network_git(remote,args,token=None,username=None,cwd=None,timeout=180,auth_used=None):
    user=credentials(remote,token,username)
    secret=bytearray(token.encode("ascii")) if user else None
    try:
        with proxy_for(remote) as proxy, askpass_env(user,secret,ttl=timeout,used=auth_used) as askpass:
            config=[*HARDEN,("http.proxy",proxy),("http."+remote.url+".proxy",proxy)]
            env=settings(clean_env(),config)
            env.update(askpass)
            try:
                return git_call(args,env,cwd,timeout=timeout)
            finally:
                env.clear()
    finally:
        if secret is not None:
            secret[:]=b"\0"*len(secret)

def test_remote_connection(repo_url,provider="auto",auth_token=None,username=None):
    remote=validate_remote(repo_url,provider)
    credentials(remote,auth_token,username)
    result={"reachable":False,"provider":remote.provider,"default_branch":None,"available_branches":[],"available_tags":[],"auth_status":"auth_failed" if auth_token else "unavailable","error_hint":None}
    used=[]
    try:
        out=network_git(remote,["ls-remote","--symref","--",remote.url,"HEAD","refs/heads/*","refs/tags/*"],auth_token,username,timeout=25,auth_used=used)
    except GitFailure:
        result["error_hint"]="Git connection failed; check TLS, DNS, repository access and token scope. Authentication failure cannot be distinguished from every transport failure."
        return result
    result.update(reachable=True,auth_status="authenticated" if "password" in used else "public")
    for row in out.splitlines():
        if "\t" not in row:
            continue
        value,ref=row.split("\t",1)
        if ref=="HEAD" and value.startswith("ref: refs/heads/"):
            try:
                branch=validate_branch(value[len("ref: refs/heads/"):])
                if not auth_token or auth_token not in branch:
                    result["default_branch"]=branch
            except ValueError:
                pass
        for prefix,key in (("refs/heads/","available_branches"),("refs/tags/","available_tags")):
            if ref.startswith(prefix) and not ref.endswith("^{}") and len(result[key])<500:
                try:
                    name=validate_branch(ref[len(prefix):])
                    if name and (not auth_token or auth_token not in name):
                        result[key].append(name)
                except ValueError:
                    pass
    return result

def normalize_ref(value=None,ref_type="auto"):
    if ref_type not in ("auto","branch","tag","commit"):
        raise ValueError("Invalid ref type.")
    if value is None or value=="":
        if ref_type not in ("auto","branch"):
            raise ValueError("A tag or commit is required.")
        return "branch",None
    if not isinstance(value,str):
        raise ValueError("Invalid ref.")
    if value.startswith("refs/tags/") and ref_type in ("auto","tag"):
        ref_type,value="tag",value[len("refs/tags/"):]
    elif value.startswith("refs/heads/") and ref_type in ("auto","branch"):
        ref_type,value="branch",value[len("refs/heads/"):]
    if ref_type=="auto":
        ref_type="commit" if re.fullmatch(r"[0-9a-fA-F]{7,40}",value) else "branch"
    if ref_type=="commit":
        if not re.fullmatch(r"[0-9a-fA-F]{7,40}",value):
            raise ValueError("Commit must be a 7–40 character hexadecimal SHA.")
        return ref_type,value.lower()
    return ref_type,validate_branch(value)

def checkout_ref(remote,target,kind,value,mode,token,username):
    # Exact refs, not ambiguous branch/tag DWIM. HEAD discovery for default.
    if kind=="branch" and value is None:
        info=test_remote_connection(remote.url,remote.provider,token,username)
        value=info["default_branch"]
        if not info["reachable"]:
            raise GitFailure("Git operation failed. Check repository access, branch, token scope and connectivity.")
        if not value:
            raise GitFailure("Remote default branch unavailable.")
    git_call(["init","--quiet","--template=",str(target)])
    git_call(["remote","add","origin",remote.url],cwd=target)
    git_call(["config","--local","core.symlinks","false"],cwd=target)
    git_call(["config","--local","core.hooksPath",os.devnull],cwd=target)
    fetch=["fetch","--no-tags","--no-recurse-submodules"]
    exact=("refs/heads/"+value if kind=="branch" else "refs/tags/"+value if kind=="tag" else value)
    if kind=="commit" and len(value)<40:
        # Abbreviations cannot be requested reliably on the wire. Fetch
        # advertised histories, then resolve locally and reject ambiguity.
        network_git(remote,[*fetch,"--",remote.url,"+refs/heads/*:refs/remotes/origin/*","+refs/tags/*:refs/tags/*"],token,username,cwd=target)
        mode="full"
        matches=git_call(["rev-parse","--disambiguate="+value],cwd=target).splitlines()
        if len(matches)!=1:
            raise GitFailure("Commit abbreviation is missing or ambiguous.")
        sha=git_call(["rev-parse","--verify",matches[0]+"^{commit}"],cwd=target)
        if sha!=matches[0]:
            raise GitFailure("Ref is not a commit.")
    else:
        try:
            network_git(remote,[*fetch,*(["--depth","1"] if mode=="shallow" else []),"--",remote.url,exact],token,username,cwd=target)
            sha=git_call(["rev-parse","--verify","FETCH_HEAD^{commit}"],cwd=target)
        except GitFailure:
            if kind!="commit":
                raise
            network_git(remote,[*fetch,*(["--unshallow"] if git_call(["rev-parse","--is-shallow-repository"],cwd=target)=="true" else []),"--",remote.url,"+refs/heads/*:refs/remotes/origin/*","+refs/tags/*:refs/tags/*"],token,username,cwd=target)
            mode="full"
            sha=git_call(["rev-parse","--verify",value+"^{commit}"],cwd=target)
        if kind=="commit" and sha!=value:
            raise GitFailure("Requested commit did not resolve exactly.")
    if token and value and token in value:
        raise ValueError("Credential-like ref rejected.")
    if kind=="branch":
        git_call(["checkout","-B",value,sha,"--"],cwd=target)
        git_call(["update-ref","refs/remotes/origin/"+value,sha],cwd=target)
    else:
        git_call(["checkout","--detach",sha,"--"],cwd=target)
    actual="shallow" if git_call(["rev-parse","--is-shallow-repository"],cwd=target)=="true" else "full"
    if mode=="full" and actual!="full":
        raise GitFailure("Remote did not provide full history.")
    return value,sha,actual

def validate_managed_config(target,branch):
    directory=target/".git"
    path=directory/"config"
    if path.is_symlink() or not path.is_file() or path.stat().st_size>65536 or (directory/"config.worktree").exists() or (directory/"config.worktree").is_symlink() or (directory/"objects/info/alternates").exists() or (directory/"objects/info/http-alternates").exists():
        raise GitConflict("Managed Git configuration or object storage is unsafe.")
    allowed={"core.repositoryformatversion","core.filemode","core.bare","core.logallrefupdates","core.symlinks","core.hookspath","core.ignorecase","core.precomposeunicode","remote.origin.url","remote.origin.fetch","branch."+(branch or "").lower()+".remote","branch."+(branch or "").lower()+".merge"}
    keys=git_call(["config","--file",str(path),"--no-includes","--name-only","--list"]).splitlines()
    if not keys or any(k.lower() not in allowed for k in keys) or len(set(k.lower() for k in keys))!=len(keys):
        raise GitConflict("Unexpected managed Git configuration; sync refused.")

def timestamp():
    return datetime.now(timezone.utc).isoformat()

class GitConnector:
    def __init__(self,registry):
        self.registry=registry
        self.base=registry.path.parent/"repos"

    def managed_path(self,project_id):
        validate_project_id(project_id)
        base=self.base
        if base.is_symlink() or not base.resolve().is_relative_to(self.registry.path.parent.resolve()):
            raise ValueError("Unsafe managed repository directory.")
        target=base/project_id
        assert_within_base(base,target)
        if target.is_symlink() or target.resolve().parent!=base.resolve():
            raise ValueError("Unsafe managed project path.")
        return target

    def connect(self,project_id,repo_url,provider="auto",branch=None,clone_mode="shallow",auth_token=None,username=None,trust_execution=False,auto_scan=True,ref_type="auto",ref=None):
        project_id=validate_project_id(project_id)
        if branch is not None and ref is not None:
            raise ValueError("Specify branch or ref, not both.")
        kind,value=normalize_ref(ref if ref is not None else branch,ref_type)
        if clone_mode not in ("shallow","full") or trust_execution is not False or type(auto_scan) is not bool:
            raise ValueError("Initial clone is read-only; authorize execution separately.")
        remote=validate_remote(repo_url,provider)
        credentials(remote,auth_token,username)
        with self.registry.lock:
            target=self.managed_path(project_id)
            if any(k.casefold()==project_id.casefold() for k in self.registry._records()) or target.exists():
                raise GitConflict("Project ID already exists.")
            self.base.mkdir(mode=0o700,parents=True,exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=".clone-",dir=self.base) as temp:
                staging=Path(temp)/"checkout"
                value,sha,actual=checkout_ref(remote,staging,kind,value,clone_mode,auth_token,username)
                staging.rename(target)
                try:
                    self.registry.add_managed(project_id,target,{"provider":remote.provider,"remote_url":remote.url,"default_branch":value if kind=="branch" else None,"clone_mode":actual,"connected_via":"web","last_synced_at":timestamp(),"trust_execution":False,"ref_type":kind,"checked_out_ref":value if kind!="commit" else sha,"head_sha":sha,"pinned_immutable_ref":kind!="branch"})
                except Exception:
                    shutil.rmtree(target)
                    raise
            return self.registry.public(project_id)

    def sync_repository(self,project_id,auth_token=None,username=None,upgrade_to_full_history=False,new_ref=None,ref_type="auto"):
        if type(upgrade_to_full_history) is not bool:
            raise ValueError("Invalid history upgrade flag.")
        with self.registry.lock:
            item=self.registry.get(project_id)
            if item.get("connected_via")!="web":
                raise ValueError("Only managed web repositories can be synchronized here.")
            target=self.managed_path(project_id)
            if target.resolve()!=item["root"].resolve() or not target.is_dir() or (target/".git").is_symlink() or not (target/".git").is_dir():
                raise ValueError("Managed checkout is missing or unsafe.")
            kind=item.get("ref_type","branch")
            branch=validate_branch(item.get("default_branch"))
            validate_managed_config(target,branch)
            old=git_call(["rev-parse","HEAD"],cwd=target)
            if git_call(["status","--porcelain","--untracked-files=all"],cwd=target):
                raise GitConflict("Managed checkout is dirty; sync refused.")
            if kind=="branch":
                if not branch or git_call(["symbolic-ref","--short","HEAD"],cwd=target)!=branch:
                    raise GitConflict("Managed checkout is on a different branch.")
            elif old!=item.get("head_sha"):
                raise GitConflict("Pinned checkout has changed.")
            shallow=git_call(["rev-parse","--is-shallow-repository"],cwd=target)=="true"
            if kind!="branch" and new_ref is None and not (shallow and upgrade_to_full_history):
                return self.registry.public(project_id)
            remote=validate_remote(item["remote_url"],item["provider"])
            credentials(remote,auth_token,username)
            if git_call(["config","--local","--get","remote.origin.url"],cwd=target)!=remote.url:
                raise GitConflict("Managed checkout origin has changed.")
            if new_ref is not None:
                # Explicit ref switch uses a new staging checkout. Preserve the old
                # directory on failure and refuse to discard linked worktrees.
                if git_call(["worktree","list","--porcelain"],cwd=target).count("worktree ")!=1:
                    raise GitConflict("Remove linked worktrees before switching refs.")
                selected,value=normalize_ref(new_ref,ref_type)
                mode="full" if upgrade_to_full_history or not shallow else "shallow"
                with tempfile.TemporaryDirectory(prefix=".switch-",dir=self.base) as temp:
                    staging=Path(temp)/"checkout";backup=Path(temp)/"previous"
                    value,sha,actual=checkout_ref(remote,staging,selected,value,mode,auth_token,username)
                    target.rename(backup)
                    try:
                        staging.rename(target)
                        self.registry.update_managed(project_id,{"clone_mode":actual,"last_synced_at":timestamp(),"ref_type":selected,"default_branch":value if selected=="branch" else None,"checked_out_ref":value if selected!="commit" else sha,"head_sha":sha,"pinned_immutable_ref":selected!="branch","trusted":False,"trust_execution":False,"recipe":None,"starter_recipe":None})
                    except BaseException:
                        if target.exists():
                            shutil.rmtree(target)
                        backup.rename(target)
                        raise
                return self.registry.public(project_id)
            args=["fetch","--prune","--no-tags","--no-recurse-submodules"]
            if shallow and upgrade_to_full_history:
                args.append("--unshallow")
            if kind!="branch":
                try:
                    network_git(remote,[*args,"--",remote.url,old],auth_token,username,cwd=target)
                except GitFailure:
                    network_git(remote,[*args,"--",remote.url,"refs/heads/*"],auth_token,username,cwd=target)
                if git_call(["rev-parse","HEAD"],cwd=target)!=old or git_call(["rev-parse","--is-shallow-repository"],cwd=target)=="true":
                    raise GitFailure("Could not expand pinned history.")
                self.registry.update_managed(project_id,{"clone_mode":"full","last_synced_at":timestamp()})
                return self.registry.public(project_id)
            network_git(remote,[*args,"--",remote.url,"refs/heads/"+branch],auth_token,username,cwd=target)
            new=git_call(["rev-parse","--verify","FETCH_HEAD^{commit}"],cwd=target)
            try:
                git_call(["merge-base","--is-ancestor",old,new],cwd=target)
            except GitFailure:
                raise GitConflict("Remote branch is not a fast-forward; checkout left unchanged.") from None
            git_call(["merge","--ff-only","--no-edit","--",new],cwd=target)
            git_call(["update-ref","refs/remotes/origin/"+branch,new],cwd=target)
            mode="shallow" if git_call(["rev-parse","--is-shallow-repository"],cwd=target)=="true" else "full"
            changes={"clone_mode":mode,"last_synced_at":timestamp(),"head_sha":new,"ref_type":"branch","checked_out_ref":branch,"pinned_immutable_ref":False}
            if old!=new:
                changes.update(trusted=False,trust_execution=False,recipe=None,starter_recipe=None)
            self.registry.update_managed(project_id,changes)
            return self.registry.public(project_id)

    def remove(self,project_id,delete_checkout=False):
        if type(delete_checkout) is not bool:
            raise ValueError("Invalid deletion option.")
        with self.registry.lock:
            item=self.registry.get(project_id)
            target=None
            if delete_checkout:
                if item.get("connected_via")!="web":
                    raise ValueError("Local CLI checkouts cannot be deleted by VeriOps.")
                target=self.managed_path(project_id)
                if target.resolve()!=item["root"].resolve():
                    raise ValueError("Managed path mismatch.")
                if target.exists() and git_call(["worktree","list","--porcelain"],cwd=target).count("worktree ")!=1:
                    raise GitConflict("Remove linked worktrees before deleting the checkout.")
            # Membership validation is transactional. Never delete checkout data
            # before the registry confirms this project can be unregistered.
            self.registry.remove(project_id)
            if target is not None and target.exists():
                try:
                    shutil.rmtree(target)
                except OSError:
                    return {"id":project_id,"removed":True,"checkout_deleted":False,"warning":"Checkout cleanup incomplete; inspect the managed path locally."}
            return {"id":project_id,"removed":True,"checkout_deleted":delete_checkout}
