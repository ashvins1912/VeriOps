# VeriOps

Verification-first auditing and controlled remediation for Python service repositories. This MVP inventories source, surfaces static review leads, and replays approved remediation recipes against immutable Git commits. It never deploys or pushes changes automatically.

## Quick start

Requires Git, Python 3.11+ and pytest. Clone the repository with full history (the baseline commit is required).

```sh
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e '.[test]'
veriops discover
python -m pytest -q
veriops heal --recipe recipes/demo.json --output .veriops/demo
```

The last command scans an isolated worktree, verifies exactly the expected adversarial failures, applies a pre-authored source-only patch, verifies all baseline tests and preserves a verified diff and sanitized evidence. The main checkout is not altered. Inspect `.veriops/demo/summary.json` and `verified.patch`. The checked-in demo is already fixed; replay targets its historic RED commit.

## Project layout

- `src/veriops/discovery.py`: AST inventory, literal SQL schema extraction and direct ingress-to-sink review leads.
- `src/veriops/pipeline.py`: isolated Git worktree, RED/GREEN gates and evidence capture.
- `src/services/`: three in-process demo handlers plus SQLite persistence.
- `tests/veriops_audit/`: four reproductions and two transactional controls.
- `tests/test_services.py`, `tests/test_pipeline.py`: baseline and gate regression tests.
- `recipes/`: explicit baseline SHA, expected JUnit test identifiers and candidate patch.
- `docs/system-map.json`, `docs/system-map.before.json`: post/pre-fix source inventories.
- `docs/verification-evidence.json`, `VERIOPS_REPORT.md`: recorded evidence and findings.
- `.github/workflows/ci.yml`: full-history checkout and verification across Python 3.11–3.13.

## Extending to another repository

1. Run `veriops discover --root /path/to/repo --output /path/to/system-map.json` and manually review the leads.
2. In that repository, commit deterministic reproductions under `tests/veriops_audit/` before changing source. Install that repository's test dependencies in the active environment.
3. Author a minimal candidate patch that changes only `src/` and a JSON recipe with `baseline_ref` (full Git SHA including red tests), `patch` (relative filename beside recipe), and `expected_failures` (exact JUnit `classname::name` values).
4. Run `veriops heal --root /path/to/repo --recipe /path/to/recipe.json --output /path/to/evidence` and review the resulting verified patch. Apply it only against the intended baseline after review.

## Scope and trust boundaries

MVP supports Python source under `src/`, literal route/consumer decorators, literal SQL and heuristic direct sensitive-name references. It does not resolve dynamic routes, transitive flows, caches through wrappers, ORM relationships, runtime authentication or Java/TypeScript services. A clean scan is not proof of safety. Demo decorators declare contracts rather than running HTTP servers or brokers. The demo trusts an upstream authenticated principal and a trusted event producer; real adapters must enforce these assumptions. Events must have stable tenant-local identifiers; conflicting payloads with reused identifiers are not detected. Tenant-level authorization is demonstrated, not per-user ownership.

Recipes and test suites must be trusted: Git worktrees isolate changes, not code execution. Run in a disposable sandbox without production credentials for unfamiliar code. The output directory must be dedicated to one run and writable; only sanitized test identifiers/counts are retained, but patches and maps can disclose source. No generic AI test or patch generation, live database scanning, deployment or automatic PR creation is included. Human-reviewed recipes are the remediation input.

MIT licensed.

## React + Vite dashboard

The local console supports audit execution, service inventory, pre/post-patch findings, RED/GREEN evidence, run history and verified patch export.

### Start (development)

Requires a full Git clone, Python 3.11+, Git and Node.js 22.12+.

Terminal 1, from the repository root:

```bash
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e '.[test]'
python -m veriops.server
```

Terminal 2:

```bash
cd frontend
npm install
npm run dev
```

Open http://127.0.0.1:5173. Vite proxies requests to the API at http://127.0.0.1:8000. Click **Run demo audit**. The app polls for completion; the backend executes the real trusted recipe and persists run records under `.veriops/runs/`.

### Run a built application

From the repository root (with the Python environment activated):

```bash
npm --prefix frontend install
npm --prefix frontend run build
python -m veriops.server
```

Open http://127.0.0.1:8000. The API serves the Vite build and JSON endpoints on the same origin. No separate frontend server is needed. Use Vite dev or the built server (not Vite preview) for audit execution.

### API

| Method | Path | Purpose |
|---|---|---|
| GET | /api/health | Local API readiness |
| GET | /api/system-map | Current static source inventory |
| GET | /api/runs | Saved run list |
| POST | /api/runs | Start the trusted recipe; JSON body `{"recipe":"demo"}` |
| GET | /api/runs/{id} | Run state, evidence and verified patch |

One audit at a time. Run IDs are generated by the server; arbitrary repository paths, commands, patches and recipes are not accepted over HTTP. The server is deliberately bound to loopback with Host/Origin checks. It is a **single-user local development console**, not a publicly deployable authenticated service. Do not expose its port or run untrusted test code with production credentials. Restarting the server marks interrupted runs blocked. A verified patch does not automatically modify the live checkout.

### Verify

```bash
python -m pytest -q
npm --prefix frontend run build
python scripts/smoke_dashboard.py
```

The smoke test exercises the built index, inventory API, a real RED/GREEN audit and patch evidence via HTTP. The CI workflow checks backend tests on Python 3.11–3.13 and builds/smoke-tests the frontend on Node 22. Local recorded verification evidence in the original report refers to the original commit IDs; the published replay recipe uses the restored reachable RED commit.
