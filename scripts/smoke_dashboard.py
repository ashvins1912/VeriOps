"""Exercise the production static server and the real audit pipeline."""
import json
from pathlib import Path
import tempfile
import threading
import time
from urllib.request import Request, urlopen
from veriops.server import AuditStore, make_server
from veriops.projects import ProjectRegistry
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp:
    target = Path(tmp)/'target'
    recipe = subprocess.check_output([sys.executable,str(root/'tests/qa_checkout.py'),str(target)],text=True).strip()
    registry = ProjectRegistry(Path(tmp)/'projects.json')
    registry.add('qa-target',target,recipe,trusted=True)
    store = AuditStore(root, Path(tmp)/'runs', registry=registry)
    with make_server(store, port=0, dist=root / 'frontend/dist') as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f'http://127.0.0.1:{server.server_port}'
        try:
            with urlopen(base + '/', timeout=10) as response:
                assert '<div id="root">' in response.read().decode()
            with urlopen(base + '/api/system-map?project=qa-target', timeout=10) as response:
                assert json.load(response)['services'][0]['file']=='src/service.py'
            req = Request(base + '/api/runs', data=b'{"project_id":"qa-target","mode":"heal"}', headers={'Content-Type':'application/json'})
            with urlopen(req, timeout=10) as response:
                assert response.status == 202
                run_id = json.load(response)['id']
            for _ in range(180):
                with urlopen(base + '/api/runs/' + run_id, timeout=10) as response:
                    result = json.load(response)
                if result['status'] != 'running':
                    break
                time.sleep(1)
            assert result['status'] == 'verified', result.get('error')
            assert result['red']['exit_code'] == 1 and result['green']['exit_code'] == 0
            assert result['patch']
            print('Dashboard HTTP smoke check passed.')
        finally:
            server.shutdown()
            thread.join(timeout=5)
