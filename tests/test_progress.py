import threading
import time
from pathlib import Path
from veriops.progress import initial,advance,finish,stage,observe,repository_status
from veriops.server import AuditStore,make_server
from veriops.projects import ProjectRegistry
from test_server import registry_for,request

def test_mode_specific_progress_and_blocked_stages():
    state=initial("heal")
    for key in ("prepare","discovery","red"):
        state=advance(state,key)
    state=finish(state,"blocked")
    assert [s["status"] for s in state["stages"]]==["complete","complete","blocked","not_run","not_run","not_run","not_run"]
    assert [s["id"] for s in initial("scan")["stages"]]==["discovery","report"]
    assert initial("propose_test")["stages"][-1]["id"]=="proposal"

def test_active_repository_status_over_historical_selection():
    projects=[{"id":"a","can_execute":False,"can_heal":False},{"id":"b","can_execute":True,"can_heal":False}]
    records=[{"id":"latest","project_id":"a","status":"scanned"},{"id":"active","project_id":"a","status":"running"}]
    result=repository_status(projects,records)
    assert result[0]["latest_run"]["id"]=="active"
    assert result[1]["latest_run"] is None and result[1]["readiness"]=="recipe_required"

def test_progress_visible_during_run_and_persisted(tmp_path):
    reached=threading.Event();release=threading.Event()
    def runner(root,recipe,output):
        for key in ("prepare","discovery","red"):
            stage(key)
        reached.set()
        assert release.wait(10)
        raise RuntimeError("fixture blocks")
    store=AuditStore(tmp_path,tmp_path/"runs",runner=runner,registry=registry_for(tmp_path))
    with make_server(store,port=0) as server:
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        try:
            base=f"http://127.0.0.1:{server.server_port}"
            run=request(base,"/api/runs",{"project_id":"fixture","mode":"heal"})[1]
            assert reached.wait(5)
            status=request(base,"/api/repository-status")[1][0]
            assert status["latest_run"]["id"]==run["id"]
            assert status["latest_run"]["progress"]["stages"][2]["status"]=="running"
            release.set()
            for _ in range(100):
                detail=request(base,"/api/runs/"+run["id"])[1]
                if detail["status"]=="blocked":break
                time.sleep(.02)
            assert detail["progress"]["stages"][2]["status"]=="blocked"
            assert detail["progress"]["stages"][3]["status"]=="not_run"
            restarted=AuditStore(tmp_path,tmp_path/"runs",registry=store.registry)
            assert restarted.repository_status()[0]["latest_run"]["progress"]==detail["progress"]
        finally:
            release.set();server.shutdown();worker.join(timeout=5)

def test_scan_progress_has_no_verification_gates(tmp_path):
    store=AuditStore(tmp_path,tmp_path/"runs",registry=registry_for(tmp_path))
    run=store.start("fixture","scan")
    for _ in range(250):
        detail=store.detail(run["id"])
        if detail["status"]!="running":break
        time.sleep(.02)
    assert detail["status"]=="scanned"
    assert [s["status"] for s in detail["progress"]["stages"]]==["complete","complete"]
