"""Shared fixed-origin authorized HTTP transport for read-only QA.

No redirects, proxy environment, user-supplied headers, arbitrary URL routing,
cloud metadata, network scanning or mutating methods. DNS is pinned once.
"""
from dataclasses import dataclass
import http.client
import ipaddress
import os
import re
import socket
import ssl
from urllib.parse import urlsplit

@dataclass(frozen=True)
class Target:
    scheme:str
    host:str
    port:int
    path:str
    ip:str

def authorize(url,confirm,resolver=None):
    if confirm is not True or not isinstance(url,str) or not 1<=len(url)<=2000 or any(ord(c)<33 or ord(c)==127 for c in url):
        raise ValueError("Explicit authorized target confirmation is required.")
    u=urlsplit(url)
    if u.scheme not in {"http","https"} or not u.hostname or u.username or u.password or u.fragment or u.query or "\\" in url or "%" in u.netloc:
        raise ValueError("Use one HTTP(S) endpoint without credentials or query strings.")
    host=u.hostname.lower()
    if not re.fullmatch(r"[a-z0-9.-]{1,253}",host):
        raise ValueError("Invalid target hostname.")
    approved={h.strip().lower() for h in os.environ.get("VERIOPS_ALLOWED_TARGET_HOSTS","").split(",") if h.strip()}
    local=host in {"localhost","127.0.0.1"}
    if not local and host not in approved:
        raise ValueError("Target hostname is not allowlisted.")
    port=u.port if u.port is not None else (443 if u.scheme=="https" else 80)
    if not 1<=port<=65535:raise ValueError("Invalid port.")
    path=u.path or "/"
    if not re.fullmatch(r"/[A-Za-z0-9._~/-]{0,1500}",path) or ".." in path.split("/") or path.startswith("//"):
        raise ValueError("Use a fixed, ordinary endpoint path.")
    addresses=sorted({x[4][0] for x in (resolver or socket.getaddrinfo)(host,port,type=socket.SOCK_STREAM)})
    if not addresses or len(addresses)>16:raise ValueError("Invalid target DNS resolution.")
    for a in addresses:
        ip=ipaddress.ip_address(a)
        if local and ip.is_loopback:
            continue
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved or getattr(ip,"ipv4_mapped",None) or getattr(ip,"is_site_local",False) or (ip.version==6 and (ip in ipaddress.ip_network("64:ff9b::/96") or ip in ipaddress.ip_network("64:ff9b:1::/48"))):
            raise ValueError("Special-use target address refused.")
        if local and not ip.is_loopback:raise ValueError("Loopback DNS mismatch.")
        if not local and (ip.is_loopback or ip.is_global):
            raise ValueError("Only approved private staging addresses are supported.")
        if not local and not (ip.version==4 and any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))):
            raise ValueError("Only approved RFC1918 staging addresses are supported.")
    return Target(u.scheme,host,port,path,next((a for a in addresses if a=='127.0.0.1'),addresses[0]))

class PinnedHTTP(http.client.HTTPConnection):
    def __init__(self,target):
        super().__init__(target.host,target.port,timeout=3)
        self.target=target
    def connect(self):
        self.sock=socket.create_connection((self.target.ip,self.target.port),timeout=self.timeout)
        if self.target.scheme=="https":
            self.sock=ssl.create_default_context().wrap_socket(self.sock,server_hostname=self.target.host)

def request(target,method="GET",origin=False,read_body=False):
    if method not in {"GET","HEAD","OPTIONS"}:raise ValueError("Read-only methods required.")
    conn=PinnedHTTP(target)
    try:
        headers={"Accept":"application/json,text/html","Connection":"close","User-Agent":"VeriOps-authorized-QA/1"}
        if origin:headers["Origin"]="https://veriops-probe.invalid"
        conn.request(method,target.path,headers=headers)
        res=conn.getresponse()
        # Never persist response bodies or arbitrary headers; inspect only booleans.
        header_names={k.lower() for k,_ in res.getheaders()}
        cookies=res.headers.get_all("Set-Cookie") or []
        allow=res.getheader("Access-Control-Allow-Origin","")
        flags={"headers":sorted(header_names & {"content-security-policy","strict-transport-security","x-frame-options","x-content-type-options","server","access-control-allow-origin"}),"cors_wildcard_or_reflected":allow in {"*","https://veriops-probe.invalid"},"cors_credentials":res.getheader("Access-Control-Allow-Credentials","").lower()=="true","cookies":[{"http_only":bool(re.search(r"(?:^|;)\s*httponly\s*(?:;|$)",c,re.I)),"secure":bool(re.search(r"(?:^|;)\s*secure\s*(?:;|$)",c,re.I)),"same_site":bool(re.search(r";\s*samesite\s*=",c,re.I))} for c in cookies[:50]]}
        body=res.read(65537) if read_body else b""
        if len(body)>65536:raise ValueError("Response exceeds QA body budget.")
        return res.status,flags,body
    finally:conn.close()
