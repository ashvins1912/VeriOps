"""Exercise the production static server and the real audit pipeline."""
import json
from pathlib import Path
import tempfile
import threading
import time
from urllib.request import Request, urlopen
from veriops.server import AuditStore, make_server

root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp:
    store = AuditStore(root, tmp)
    with make_server(store, port=0, dist=root / 'frontend/dist') as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f'http://127.0.0.1:{server.server_port}'
        try:
            with urlopen(base + '/', timeout=10) as response:
                assert '<div id="root">' in response.read().decode()
            with urlopen(base + '/api/system-map', timeout=10) as response:
                assert len(json.load(response)['routes']) == 2
            req = Request(base + '/api/runs', data=b'{"recipe":"demo"}', headers={'Content-Type':'application/json'})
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
