"""Local Docker entry point; retains the HTTP server's loopback trust boundary."""
import argparse
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import select
import signal
import socket
import socketserver
import threading
from urllib.request import Request, urlopen

from .server import AuditStore, make_server, now

RELAY_PORT=8080

def browser_port():
    port=int(os.environ.get("VERIOPS_LOCAL_PORT","8000"))
    if not 1024<=port<=65535 or port==RELAY_PORT:
        raise ValueError("VERIOPS_LOCAL_PORT must be 1024–65535 and cannot equal 8080.")
    return port

class Relay(socketserver.ThreadingTCPServer):
    """Bounded TCP relay: preserve Host, Origin, Authorization and HTTP body."""
    allow_reuse_address=True
    daemon_threads=True
    request_queue_size=32
    def __init__(self,address,backend_port):
        self.backend_port=backend_port
        self.slots=threading.BoundedSemaphore(32)
        super().__init__(address,RelayHandler)
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,address)
        except BaseException:
            self.slots.release()
            raise
    def process_request_thread(self,request,address):
        try:
            super().process_request_thread(request,address)
        finally:
            self.slots.release()
    def handle_error(self,request,address):
        pass # No client content or connection diagnostics in logs.

class RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with socket.create_connection(("127.0.0.1",self.server.backend_port),timeout=5) as upstream:
                self.request.settimeout(15)
                upstream.settimeout(15)
                readers=[self.request,upstream]
                peers={self.request:upstream,upstream:self.request}
                while readers:
                    ready,_,_=select.select(readers,[],[],600)
                    if not ready:
                        break
                    for source in ready:
                        chunk=source.recv(65536)
                        if not chunk:
                            readers.remove(source)
                            try:
                                peers[source].shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                        else:
                            peers[source].sendall(chunk)
        except (OSError,ValueError):
            pass

@contextmanager
def exclusive_state(directory):
    directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd=os.open(directory/"container.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"r+") as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("This Docker state volume already has an active VeriOps instance.") from None
        yield

def recover_interrupted(store):
    # This volume is exclusive to this container process. PID numbers are
    # recycled between containers, so do not use PID existence alone.
    for record in store.list():
        if record["status"]=="running":
            record.update(status="blocked",finished_at=now(),error="Previous container stopped before the audit completed.")
            if record.get("progress"):
                from .progress import finish
                record["progress"]=finish(record["progress"],"blocked")
            store._save(record)
    with store.state.transaction() as conn:
        conn.execute("DELETE FROM operations WHERE namespace=?",(store.namespace,))

def healthcheck():
    # Static UI is intentionally readable even when API tokens are configured.
    request=Request(f"http://127.0.0.1:{RELAY_PORT}/",headers={"Host":f"127.0.0.1:{browser_port()}"})
    with urlopen(request,timeout=3) as response:
        return 0 if response.status==200 and b"<html" in response.read(65536).lower() else 1

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--healthcheck",action="store_true")
    args=parser.parse_args(argv)
    if args.healthcheck:
        return healthcheck()
    os.umask(0o077)
    root=Path("/app")
    state=root/".veriops"
    port=browser_port()
    with exclusive_state(state):
        store=AuditStore(root,state/"runs")
        recover_interrupted(store)
        with make_server(store,port=port,dist=root/"frontend/dist") as backend, Relay(("0.0.0.0",RELAY_PORT),port) as relay:
            stop=threading.Event()
            def terminate(*_):
                stop.set()
            signal.signal(signal.SIGTERM,terminate)
            signal.signal(signal.SIGINT,terminate)
            def serve(server):
                try:
                    server.serve_forever(poll_interval=.1)
                finally:
                    stop.set()
            threads=[threading.Thread(target=serve,args=(server,),daemon=True) for server in (backend,relay)]
            for thread in threads:
                thread.start()
            print(f"VeriOps local dashboard: publish 127.0.0.1:{port}:{RELAY_PORT}",flush=True)
            try:
                stop.wait()
            finally:
                relay.shutdown()
                backend.shutdown()
                for thread in threads:
                    thread.join(timeout=3)
    return 0

if __name__=="__main__":
    raise SystemExit(main())
