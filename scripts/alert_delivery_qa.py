"""Actual Alertmanager webhook delivery against synthetic loopback alerts only."""
import argparse
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request

NAMES=("VeriOpsQueueDelayed","VeriOpsExpiredWorkerLease","VeriOpsMetricsUnavailable","VeriOpsHttpErrorRateHigh")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def run(binary):
    delivered=set()
    invalid=[]
    lock=threading.Lock()
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_POST(self):
            try:
                length=int(self.headers.get("Content-Length","0"))
                if self.path!="/qa" or not 0<length<=65536:raise ValueError("Invalid synthetic webhook.")
                body=json.loads(self.rfile.read(length))
                if body.get("receiver")!="qa" or body.get("status")!="firing":raise ValueError("Unexpected notification.")
                names=[]
                for alert in body["alerts"]:
                    labels=alert["labels"];name=labels.get("alertname")
                    if labels!={"alertname":name,"severity":"warning","job":"veriops","instance":"synthetic"} or name not in NAMES or alert.get("status")!="firing" or alert.get("annotations")!={"summary":"Synthetic QA alert"}:
                        raise ValueError("Unexpected or sensitive notification labels.")
                    names.append(name)
                if not names:raise ValueError("Empty notification.")
                with lock:delivered.update(names)
                self.send_response(200);self.end_headers()
            except (ValueError,KeyError,TypeError):
                with lock:invalid.append(True)
                self.send_response(400);self.end_headers()
    with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with tempfile.TemporaryDirectory(prefix="veriops-alert-qa-") as temp:
                root=Path(temp)
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1",0));port=probe.getsockname()[1]
                address=f"http://127.0.0.1:{port}"
                config={"route":{"receiver":"qa","group_by":["alertname"],"group_wait":"1s","group_interval":"1s","repeat_interval":"1h"},"receivers":[{"name":"qa","webhook_configs":[{"url":f"http://127.0.0.1:{server.server_port}/qa","send_resolved":False}]}]}
                (root/"config.yml").write_text(json.dumps(config),encoding="utf-8")
                env={k:v for k,v in os.environ.items() if k in {"PATH","LANG","LC_ALL","TZ"}}
                with subprocess.Popen([str(Path(binary).resolve()),"--config.file="+str(root/"config.yml"),"--storage.path="+str(root/"data"),"--web.listen-address=127.0.0.1:"+str(port),"--cluster.listen-address="],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as proc:
                    try:
                        deadline=time.monotonic()+20
                        while time.monotonic()<deadline:
                            if proc.poll() is not None:raise RuntimeError("Alertmanager exited.")
                            try:
                                with opener.open(address+"/-/ready",timeout=1) as r:
                                    if r.status==200:break
                            except OSError:time.sleep(.2)
                        else:raise TimeoutError("Alertmanager readiness.")
                        now=datetime.now(timezone.utc)
                        alerts=[{"labels":{"alertname":name,"severity":"warning","job":"veriops","instance":"synthetic"},"annotations":{"summary":"Synthetic QA alert"},"startsAt":now.isoformat(),"endsAt":(now+timedelta(minutes=5)).isoformat()} for name in NAMES]
                        req=urllib.request.Request(address+"/api/v2/alerts",data=json.dumps(alerts).encode(),headers={"Content-Type":"application/json"},method="POST")
                        started=time.monotonic()
                        with opener.open(req,timeout=5) as r:
                            if r.status!=200:raise RuntimeError("Synthetic alerts rejected.")
                        deadline=started+30
                        while time.monotonic()<deadline:
                            with lock:
                                if invalid:raise ValueError("Unexpected webhook payload.")
                                if delivered==set(NAMES):break
                            if proc.poll() is not None:raise RuntimeError("Alertmanager exited.")
                            time.sleep(.1)
                        else:raise TimeoutError("Expected notifications not received.")
                        return {"passed":True,"alert_trials":len(NAMES),"delivered":len(delivered),"sensitive_labels_absent":True,"elapsed_seconds":round(time.monotonic()-started,6),"scope":"Synthetic Alertmanager API to loopback webhook; rule evaluation tested separately. No external channel, production scrape or delivery certification."}
                    finally:
                        proc.terminate()
                        try:proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
        finally:server.shutdown();thread.join(timeout=5)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True)
    print(json.dumps(run(p.parse_args().binary),indent=2,sort_keys=True))
