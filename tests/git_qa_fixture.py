"""Test-only authenticated smart HTTPS Git service; never installed in production."""
import base64
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import threading
from urllib.parse import urlsplit

def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args],stderr=subprocess.DEVNULL,text=True).strip()

@contextmanager
def fixture(root):
    root=Path(root)
    root.mkdir(parents=True,exist_ok=True)
    source=root/"source"
    source.mkdir()
    git(source,"init","-q","-b","main")
    (source/"src").mkdir()
    (source/"src/api.py").write_text("def get_patient(patient_id):\n    print(patient_id)\n    return True\n")
    git(source,"add",".")
    git(source,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","initial")
    (source/"src/route.js").write_text('router.get("/connector-qa", handler);\n')
    git(source,"add",".")
    git(source,"-c","user.name=QA","-c","user.email=qa@example.invalid","commit","-qm","second")
    remote=root/"owner"/"repo.git"
    remote.parent.mkdir()
    subprocess.run(["git","clone","--bare",str(source),str(remote)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    token=secrets.token_urlsafe(32)
    auth="Basic "+base64.b64encode(("git:"+token).encode()).decode()
    seen=[]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def do_GET(self):
            self.handle_git()
        def do_POST(self):
            self.handle_git()
        def handle_git(self):
            if self.headers.get("Authorization")!=auth:
                self.send_response(401)
                self.send_header("WWW-Authenticate",'Basic realm="QA"')
                self.send_header("Content-Length","0")
                self.end_headers()
                return
            seen.append(self.path)
            parsed=urlsplit(self.path)
            data=self.rfile.read(int(self.headers.get("Content-Length","0")))
            env={**os.environ,"GIT_PROJECT_ROOT":str(root),"GIT_HTTP_EXPORT_ALL":"1","REQUEST_METHOD":self.command,"PATH_INFO":parsed.path,"QUERY_STRING":parsed.query,"CONTENT_TYPE":self.headers.get("Content-Type",""),"CONTENT_LENGTH":str(len(data)),"REMOTE_USER":"git","HTTP_GIT_PROTOCOL":self.headers.get("Git-Protocol","")}
            result=subprocess.run(["git","http-backend"],input=data,env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=30)
            raw,body=result.stdout.split(b"\r\n\r\n",1)
            status=200; headers=[]
            for line in raw.decode().split("\r\n"):
                name,value=line.split(":",1)
                if name.lower()=="status":
                    status=int(value.strip().split()[0])
                else:
                    headers.append((name,value.strip()))
            self.send_response(status)
            for name,value in headers:
                if name.lower()!="content-length":
                    self.send_header(name,value)
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    cert=root/"cert.pem";key=root/"key.pem"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=git.qa.test","-addext","subjectAltName=DNS:git.qa.test","-keyout",str(key),"-out",str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert,key)
        server.socket=ctx.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            yield {"url":f"https://git.qa.test:{server.server_port}/owner/repo.git","token":token,"cert":str(cert),"source":source,"remote":remote,"seen":seen}
        finally:
            server.shutdown()
            thread.join(timeout=5)

def install_override(monkeypatch,data):
    # Explicit test-only dependency patch: production has no private-IP override.
    from veriops import git_connector as g
    original=socket.getaddrinfo
    def resolve(host,port,*args,**kwargs):
        return original("127.0.0.1" if host=="git.qa.test" else host,port,*args,**kwargs)
    monkeypatch.setattr(socket,"getaddrinfo",resolve)
    monkeypatch.setattr(g,"public_ip",lambda address: address=="127.0.0.1")
    monkeypatch.setenv("VERIOPS_ALLOWED_GIT_HOSTS","git.qa.test")
    # Git libcurl CA bundle set via a narrowly scoped local test configuration.
    clean=g.clean_env
    def env():
        result=clean()
        result["GIT_SSL_CAINFO"]=data["cert"]
        return result
    monkeypatch.setattr(g,"clean_env",env)
