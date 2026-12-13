"""Local-only HTTP dashboard for the trusted demo recipe."""
import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import re
import threading
from urllib.parse import urlsplit
from uuid import uuid4

from .discovery import scan
from .pipeline import heal


def now():
    return datetime.now(timezone.utc).isoformat()


def read_json(path, default=None):
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return default


class AuditStore:
    def __init__(self, root, directory, runner=heal):
        self.root = Path(root).resolve()
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.runner = runner
        self.lock = threading.RLock()
        self.active = None
        for run in self.list():
            if run['status'] == 'running':
                self._save({**run, 'status': 'blocked', 'finished_at': now(), 'error': 'Server interrupted the previous run.'})

    def _save(self, record):
        path = self.directory / record['id'] / 'run.json'
        temp = path.with_suffix('.tmp')
        temp.write_text(json.dumps(record), encoding='utf-8')
        temp.replace(path)

    def list(self):
        with self.lock:
            records = [read_json(p) for p in self.directory.glob('*/run.json')]
            return sorted((r for r in records if isinstance(r, dict) and 'created_at' in r), key=lambda r: r['created_at'], reverse=True)

    def detail(self, run_id):
        if not re.fullmatch(r'[0-9a-f]{32}', run_id):
            return None
        with self.lock:
            folder = self.directory / run_id
            record = read_json(folder / 'run.json')
            if not record:
                return None
            result = dict(record)
            for key, name in [('before', 'system-map.before.json'), ('after', 'system-map.json'), ('red', 'red.json'), ('green', 'green.json')]:
                if key not in result:
                    result[key] = read_json(folder / name)
            patch = folder / 'verified.patch'
            result['patch'] = patch.read_text(encoding='utf-8') if result['status'] == 'verified' and patch.is_file() else None
            return result

    def start(self):
        with self.lock:
            if self.active:
                raise RuntimeError('An audit is already running.')
            run_id = uuid4().hex
            folder = self.directory / run_id
            folder.mkdir()
            record = {'id': run_id, 'recipe': 'demo', 'status': 'running', 'created_at': now()}
            self._save(record)
            self.active = run_id
            threading.Thread(target=self._run, args=(record, folder), daemon=True).start()
            return record

    def _run(self, record, folder):
        try:
            result = self.runner(self.root, self.root / 'recipes/demo.json', folder)
            final = {**record, 'status': 'verified' if result.get('status') == 'verified' else 'blocked'}
            for key in ('red', 'green', 'changed_files', 'diff_stat', 'baseline_ref'):
                if key in result:
                    final[key] = result[key]
        except Exception:
            final = {**record, 'status': 'blocked', 'error': 'Audit failed a verification gate or could not complete.'}
        finally:
            with self.lock:
                self._save({**final, 'finished_at': now()})
                self.active = None


def make_server(store, port=8000, dist=None):
    dist = Path(dist).resolve() if dist else None

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # Do not emit request paths or payloads into logs.

        def send_data(self, status, body, kind='application/json; charset=utf-8'):
            if isinstance(body, dict) or isinstance(body, list):
                body = json.dumps(body).encode()
            self.send_response(status)
            self.send_header('Content-Type', kind)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            self.end_headers()
            self.wfile.write(body)

        def error(self, status, message):
            self.send_data(status, {'error': message})

        def allowed(self):
            hosts = {f'127.0.0.1:{self.server.server_port}', f'localhost:{self.server.server_port}'}
            if self.headers.get('Host') not in hosts:
                self.error(403, 'Local requests only.')
                return False
            origin = self.headers.get('Origin')
            origins = {'http://' + h for h in hosts} | {'http://localhost:5173', 'http://127.0.0.1:5173'}
            if origin and origin not in origins:
                self.error(403, 'Origin not allowed.')
                return False
            return True

        def do_GET(self):
            if not self.allowed():
                return
            path = urlsplit(self.path).path
            if path == '/api/health':
                self.send_data(200, {'status': 'ok', 'mode': 'local-demo'})
            elif path == '/api/system-map':
                self.send_data(200, scan(store.root))
            elif path == '/api/runs':
                self.send_data(200, store.list())
            elif path.startswith('/api/runs/'):
                detail = store.detail(path.removeprefix('/api/runs/'))
                if detail is None:
                    self.error(404, 'Run not found.')
                else:
                    self.send_data(200, detail)
            elif dist and not path.startswith('/api/'):
                target = (dist / ('index.html' if path == '/' else path.lstrip('/'))).resolve()
                if target.is_relative_to(dist) and target.is_file():
                    self.send_data(200, target.read_bytes(), mimetypes.guess_type(target)[0] or 'application/octet-stream')
                else:
                    self.error(404, 'Not found.')
            else:
                self.error(404, 'Not found. Start Vite or build the frontend.')

        def do_POST(self):
            if not self.allowed():
                return
            if self.path != '/api/runs':
                return self.error(404, 'Not found.')
            if self.headers.get_content_type() != 'application/json':
                return self.error(415, 'JSON required.')
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if not 0 < size <= 1024:
                    raise ValueError()
                body = json.loads(self.rfile.read(size))
                if body != {'recipe': 'demo'}:
                    raise ValueError()
            except (ValueError, UnicodeError):
                return self.error(400, 'Only the trusted demo recipe is supported.')
            try:
                self.send_data(202, store.start())
            except RuntimeError:
                self.error(409, 'An audit is already running.')

    return ThreadingHTTPServer(('127.0.0.1', port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', default='.')
    parser.add_argument('--port', type=int, default=8000)
    args = parser.parse_args()
    root = Path(args.root).resolve()
    if not (root / 'recipes/demo.json').is_file():
        parser.error('Run from a full VeriOps Git checkout.')
    store = AuditStore(root, root / '.veriops/runs')
    with make_server(store, args.port, root / 'frontend/dist') as server:
        print(f'VeriOps API: http://127.0.0.1:{server.server_port}', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
