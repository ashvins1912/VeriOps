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

## One-command quick start (recommended)

Install Git, Python 3.11+ and Node.js 22.12+ with npm. Clone the **full** repository (the historical RED commit is required).

```bash
git clone https://github.com/ashvins1912/VeriOps.git
cd VeriOps
python3 scripts/start.py
```

On Windows use `py -3 scripts/start.py` instead. The launcher creates the virtual environment, installs Python and frontend dependencies, builds Vite and starts the same-origin API/dashboard. Open http://127.0.0.1:8000 and click **Run demo audit**. Stop with Ctrl+C. Use `--port 8080` if 8000 is occupied.

For subsequent launches, with the installed virtual environment activated, run `python scripts/start.py --reuse` to skip installation and build. Use `--prepare-only` to prepare without starting the server. The initial install requires access to Python and npm package registries.

Browser verification (with the virtual environment active, from the repository root):

```bash
npm --prefix frontend exec -- playwright install chromium
npm --prefix frontend run test:e2e
```

This browser test starts the actual application via the launcher, runs the historical audit, compares findings, inspects the service map and downloads the verified patch. No mock responses are used. Keep port 8000 free for this test. The application is local-only and does not provide remote multi-user authentication.

## Connect a real repository (not sample data)

From the VeriOps checkout, activate its Python virtual environment. Clone your repository normally with Git, using your own Git credentials for private repositories:

```bash
git clone https://github.com/YOUR-ORG/YOUR-REPO.git ../my-project
python -m veriops.projects add my-project ../my-project
python -m veriops.projects list
python scripts/start.py --reuse
```

Select the connected repository in the sidebar and click **Scan repository**. Results are derived from the real committed HEAD, not from fixtures. Commit changes and scan again to refresh the inventory. A scan is read-only: no repository code is executed. The scanner uses Python AST and heuristic Java/Spring, JavaScript/TypeScript/Express and SQL discovery. It reads tracked source blobs only, ignores symlinks and common generated directories, and limits scans to 1,500 files, 256 KiB per file and 20 MiB of source. Dynamic routes, multi-line declarations, full taint analysis, and other languages may be missed. The map reports coverage and skipped source count; a finding is a review lead rather than a confirmed vulnerability.

### Enable verified remediation for a real Python repository

Use a trusted repository with pytest, source under `src/`, and deterministic adversarial tests under `tests/veriops_audit/`. Commit the reproduction tests before production fixes. Prepare a reviewed source-only unified diff against the RED commit and a JSON recipe alongside that patch:

```json
{
  "baseline_ref": "FULL_40_CHARACTER_RED_COMMIT_SHA",
  "patch": "candidate.patch",
  "expected_failures": ["tests.veriops_audit.test_security::test_cross_tenant_access"]
}
```

Register or update the project:

```bash
python -m veriops.projects add my-project ../my-project --recipe /absolute/path/recipe.json --trust-execution
```

Choose **Verify remediation**. VeriOps uses the actual registered repository and its historical baseline, checks exact RED failures, applies only source changes in a detached worktree, then runs the complete pytest suite. A verified patch is exported only after GREEN succeeds. The live checkout is unchanged. Install target dependencies in the VeriOps environment first; only execute trusted projects and recipes, preferably in a disposable environment without secrets. Git worktrees are not a security sandbox. Native Java and Node adapters are documented below; their discovery remains heuristic. AI proposals are reviewed, not automatically applied.

Registry and audit histories live locally in ignored `.veriops/` files. The UI cannot register arbitrary paths or commands; registration is an explicit local CLI operation. API extensions: GET /api/projects; GET /api/system-map?project=ID; GET /api/runs?project=ID; POST /api/runs with {"project_id":"ID","mode":"scan"} or mode heal. No credentials are sent to the UI.

## Advanced verification and AI-assisted remediation

The local console supports registered Git repositories. Native verification recipes may set
`"adapter": "pytest"` (default), `"node"`, `"maven"` or `"gradle"`.
Node uses Node 22's built-in test runner with JUnit reporting, Maven runs clean verify with
Surefire/Failsafe reports, and Gradle runs clean test with JUnit XML. Install the
corresponding toolchain; Node dependencies require a checked-in package-lock.json.
Native adapters run the complete suite at RED and GREEN. The exact expected failing
test IDs must match the RED report. Build errors, skips and missing reports block healing.
Java fixes are confined to src/main Java/Kotlin files. Native test support does not
automatically cover Jest, Vitest, arbitrary Gradle tasks or every build layout.

### AI proposals (opt-in, review required)

Set VERIOPS_AI_BASE_URL (OpenAI-compatible API base including /v1), VERIOPS_AI_MODEL,
and optionally VERIOPS_AI_API_KEY using your local environment. Only explicitly
selected committed source files are sent. Inspect them for secrets first.

```bash
python -m veriops.proposals test --root ../my-project --file src/service.py \
  --finding "Cross-tenant access" --output /tmp/veriops-test --send-source
```

Review proposal.json, add the proposed test to the target repository, and commit
the RED reproduction before requesting a patch. For example:

```bash
python -m veriops.proposals patch --root ../my-project --file src/service.py \
  --finding "Cross-tenant access" --expected-failure 'tests.veriops_audit.test_security::test_cross_tenant_access' \
  --output /tmp/veriops-fix --send-source --trust-execution
veriops heal --root ../my-project --recipe /tmp/veriops-fix/recipe.json --output /tmp/veriops-verified
```

Patch proposal generation is blocked unless the expected tests actually fail.
Review every proposal. An AI proposal is never automatically executed or published.

### GitHub remediation pull requests

Authenticate using the official GitHub CLI (`gh auth login --hostname github.com`).
The target origin and remote base must match the reviewed RED commit. A dry run
re-verifies the recipe without pushing. Add `--publish` to explicitly authorize
a new branch and pull request; no automatic merge occurs.

```bash
python -m veriops.github_publish --root ../my-project --recipe /tmp/veriops-fix/recipe.json \
  --output /tmp/veriops-publish --repo YOUR-ORG/YOUR-REPO --base main --trust-execution
```

Use a fresh output directory for each run. Git credentials remain in the local
Git/gh credential store. No GitHub OAuth web callback is implemented in the dashboard.

### Optional local access control

Set distinct VERIOPS_VIEWER_TOKEN and VERIOPS_OPERATOR_TOKEN environment variables
(at least 32 random ASCII characters) before starting the server. Enter the token
in the dashboard's Local access section. Viewer access is read-only; operator
access allows audit execution. This is a local role gate, not multi-user production
identity management, and the server remains loopback-only.

Trusted project tests execute local code. A Git worktree is not a security sandbox;
use an isolated disposable environment without sensitive credentials. AI requests
and actual GitHub PR creation require your configured provider and authorized
GitHub account; CI cannot prove access to those external accounts.

## Dashboard AI proposals and integrity verification

Register a real checkout with `python -m veriops.projects add my-project ../my-project`.
To authorize test execution without installing a recipe yet, add `--trust-execution`.
Configure the provider in the VeriOps server's environment, restart, and open **AI proposals**.
Select only reviewed committed source files, describe the finding, and authorize disclosure.
A patch proposal requires a committed failing test and the exact expected failure IDs; the
RED run must pass its gate before the provider is asked for a fix. Proposals are saved in
the run's local proposal directory. Review and commit tests manually, or register a reviewed
candidate recipe, then click **Verify remediation**. Proposal jobs appear in project history.
Neither AI output nor its candidate patch is labeled verified. The exported verified patch
is now bound to a SHA-256 digest; legacy runs lacking a digest need to be reverified.

CI exercises the actual HTTP provider contract against a local controlled test server,
not a real model account. Configure your own provider to validate real inference.
GitHub dry-run verification is tested without publishing; an authenticated live PR requires
your GitHub account and explicit approval. Browser-native OAuth and internet-facing
multi-user authentication remain out of scope for the local console.
