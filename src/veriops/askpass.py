"""Short-lived in-memory Git askpass broker.

Only the random capability and helper location are passed to Git. No token is
placed in argv, environment variables, Git config or temporary files.
"""
from contextlib import contextmanager
import hmac
import os
from pathlib import Path
import secrets
import shlex
import socket
import socketserver
import sys
import tempfile
import threading
import time

HELPER = '''import json,os,socket,sys
prompt=sys.argv[1] if len(sys.argv)==2 else ""
kind="username" if prompt.startswith("Username for ") else "password" if prompt.startswith("Password for ") else ""
if not kind: sys.exit(1)
try:
    with socket.create_connection(("127.0.0.1",int(os.environ["VERIOPS_ASKPASS_PORT"])),timeout=5) as s:
        s.sendall((json.dumps([os.environ["VERIOPS_ASKPASS_NONCE"],kind])+"\\n").encode())
        with s.makefile("rb") as f: value=f.readline(8192)
    if not value or not value.endswith(b"\\n"): sys.exit(1)
    sys.stdout.buffer.write(value)
except (OSError,ValueError,KeyError): sys.exit(1)
'''

class Broker(socketserver.TCPServer):
    allow_reuse_address=False

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        import json
        self.connection.settimeout(2)
        broker=self.server
        try:
            nonce,kind=json.loads(self.rfile.readline(1024))
            if not isinstance(nonce,str) or not hmac.compare_digest(nonce,broker.nonce) or kind not in broker.values or time.monotonic()>broker.deadline:
                return
            # Each credential can be retrieved once for this invocation.
            data=broker.values.pop(kind)
            if broker.used is not None:
                broker.used.append(kind)
            try:
                self.wfile.write(data);self.wfile.write(b"\n")
            finally:
                data[:]=b"\0"*len(data)
        except (OSError,ValueError,TypeError):
            pass

@contextmanager
def askpass_env(username,token,ttl=180,used=None):
    if token is None:
        yield {}
        return
    values={"username":bytearray(username.encode("ascii")),"password":bytearray(token)}
    try:
        with tempfile.TemporaryDirectory(prefix="veriops-askpass-") as directory:
            path=Path(directory);os.chmod(path,0o700)
            helper=path/"helper.py";launcher=path/"askpass.sh"
            # Files contain executable plumbing only, never credentials.
            for file,content,mode in [(helper,HELPER,0o600),(launcher,"#!/bin/sh\nexec "+shlex.quote(Path(sys.executable).as_posix())+" -I "+shlex.quote(helper.as_posix())+' "$@"\n',0o700)]:
                fd=os.open(file,os.O_CREAT|os.O_EXCL|os.O_WRONLY,mode)
                with os.fdopen(fd,"w",encoding="utf-8",newline="\n") as out:out.write(content)
            with Broker(("127.0.0.1",0),Handler) as broker:
                broker.values=values;broker.used=used;broker.nonce=secrets.token_urlsafe(32);broker.deadline=time.monotonic()+ttl
                thread=threading.Thread(target=broker.serve_forever,kwargs={"poll_interval":.05},daemon=True);thread.start()
                try:
                    yield {"GIT_ASKPASS":launcher.as_posix(),"VERIOPS_ASKPASS_PORT":str(broker.server_address[1]),"VERIOPS_ASKPASS_NONCE":broker.nonce}
                finally:
                    broker.shutdown();thread.join(timeout=5)
            for file in (helper,launcher):
                # No secret payload exists on disk; overwrite helper plumbing as hygiene.
                try:
                    with file.open("r+b") as out:out.write(os.urandom(file.stat().st_size))
                finally:
                    file.unlink(missing_ok=True)
    finally:
        for data in values.values():
            data[:]=b"\0"*len(data)
