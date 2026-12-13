# VeriOps

Verification-first software engineering audit and remediation. Real repositories only: no preloaded projects, findings or audit results. Historical demonstrations are retained exclusively as test fixtures and historical engineering evidence.

## Architecture and readiness

- [Enterprise architecture, BA requirements, threat model and delivery roadmap](docs/ENTERPRISE_ROADMAP.md)
- [QA and deployment runbook](docs/QA_RUNBOOK.md)
- Local trusted verification supports pytest, Node native test, Maven and Gradle.
- Enterprise foundation supports tenant-scoped read-only committed-source scanning, durable PostgreSQL jobs, signed GitHub PR ingestion and REST/MCP/IDE/CI clients.
- The enterprise execution sandbox, fully autonomous remediation orchestration, browser-native OAuth/SSO and live GitHub App publication are release gates, not implemented production features.

## Local development: real checkout

Requires Python 3.11+, Git and Node.js 22.12+.

~~~bash
git clone https://github.com/ashvins1912/VeriOps.git
cd VeriOps
python3 scripts/start.py --prepare-only
source .venv/bin/activate
python -m veriops.projects add my-project /absolute/path/to/your/repository
python scripts/start.py --reuse
~~~

Open http://127.0.0.1:8000. The registry is empty on first install. Register only repositories you are authorized to inspect. On Windows use the virtual environment activation command for PowerShell. A full Git history is needed for historical verification recipes, not for a clean install.

To enable a reviewed candidate recipe and trusted test execution, register with --recipe /path/to/recipe.json --trust-execution. The recipe specifies baseline_ref (full commit SHA), adapter (pytest/node/maven/gradle), patch (relative filename) and expected_failures (exact failing test IDs). Commit the deterministic reproduction before requesting a fix. The local engine uses worktrees, not a security sandbox. Do not run untrusted code or expose the local server to the internet.

Configure VERIOPS_AI_BASE_URL, VERIOPS_AI_MODEL and VERIOPS_AI_API_KEY if needed for AI proposal generation. Source disclosure is explicit; no real provider is configured by default. Local GitHub publication uses python -m veriops.github_publish --help and requires reviewed evidence and authorized gh credentials.

## Enterprise scan mode

Install the enterprise optional dependencies, configure a dedicated PostgreSQL DSN, initialize the schema, generate a tenant key and register an actual Git checkout:

~~~bash
python -m pip install -e '.[enterprise,mcp,test]'
export VERIOPS_DATABASE_URL='YOUR_POSTGRES_DSN'
export VERIOPS_REPOSITORY_ROOT='/absolute/path/to/approved/repositories'
python -m veriops.enterprise init
python -m veriops.enterprise key-create my-tenant --role operator
python -m veriops.enterprise project-add my-tenant my-project /absolute/path/to/approved/repositories/my-repo
npm --prefix frontend install
npm --prefix frontend run build
python -m veriops.enterprise serve --port 8080
~~~

In another terminal with the same database and repository-root configuration:

~~~bash
python -m veriops.enterprise worker
~~~

Open http://127.0.0.1:8080/enterprise, enter the generated key, select a registered revision and queue a scan. API documentation: /docs. The API uses no default account or token; keep operator tokens confidential. Do not expose this QA foundation publicly.

## Integration clients

- MCP stdio: configure VERIOPS_API_URL and VERIOPS_API_TOKEN in the MCP client's environment, run python -m veriops.mcp_server. The client connects through the authorized REST API; tools list projects, queue scans and read evidence.
- VS Code: see [integrations/vscode](integrations/vscode/README.md) for extension development host commands.
- PR review CI client: python -m veriops.pr_review --project PROJECT_ID --revision FULL_SHA --output VERIOPS_PR_REVIEW.md. Uses the same environment variables. The registered checkout must contain the revision. Review leads are not automatically vulnerabilities. Set an explicit --fail-on-review-leads only if policy allows.
- GitHub webhook: configure VERIOPS_GITHUB_WEBHOOK_SECRET and register the repository with --github-repo OWNER/REPO --installation-id ID. Signed pull_request events queue scans of exact head SHA. Automatic checkout sync, App OAuth and native check publishing are not yet implemented.

## Verification

Run python -m pytest -q; run the full native adapters, frontend/Chromium and enterprise PostgreSQL checks in GitHub Actions. See the QA runbook. Test fixtures are not installed into the application. System maps, reports and findings are generated per actual run; historical sample reports are archived under docs/history.

## VeriOps 2.0 — policy, web QA and coding guardrails

The local console remains loopback-only. Register real repositories; no sample data is loaded.
Use Python 3.11+, Git, Node 22 and the target project's reviewed build dependencies.

~~~bash
python -m pip install -e '.[test,mcp]'
veriops discover --root /path/to/repo --policy-pack hipaa_phi,tenant_isolation --output /tmp/system-map.json
~~~

Policy packs are shipped in policies/ and packaged in the Python distribution. The YAML
schema defines rule ID, severity, kind, identifier tokens, sinks, safeguards and
remediation principle. Explicitly selected custom YAML directories may be used with
discover --policy-directory. The mandatory three built-in packs remain active for
patch verification. Static findings are review leads, not HIPAA certification or
proof of exploitability. Python uses AST and bounded local alias propagation;
JavaScript/TypeScript/Java/SQL use conservative token and pattern checks. Dynamic
dispatch, cross-service data flow, encryption-at-rest configuration and database RLS
require additional verification. The scanner reports skipped files; verification
fails closed on incomplete tracked-source coverage or parse errors. Evidence snippets
are structural summaries rather than raw sensitive values.

### Web QA recipe

Commit a failing Playwright reproduction before creating a fix. Store a reviewed recipe
and candidate.patch outside the target repo. Example schema (replace the baseline,
expected test ID, port and commands with your actual project values):

~~~json
{
  "baseline_ref": "FULL_40_CHARACTER_RED_COMMIT",
  "adapter": "playwright",
  "patch": "candidate.patch",
  "expected_failures": ["title.spec.js::title matches"],
  "base_url": "http://127.0.0.1:8123",
  "prepare_cmd": ["npm", "ci", "--ignore-scripts"],
  "app_start_cmd": ["npm", "run", "dev", "--", "--host", "127.0.0.1", "--port", "8123"],
  "playwright_cmd": ["npx", "--no-install", "playwright", "test"],
  "health_timeout": 30,
  "test_timeout": 120
}
~~~

Install browsers beforehand using the project's reviewed Playwright version.
Commands are argv arrays, not shell strings, and must be supplied by a trusted local
operator. The adapter runs on POSIX (Linux/macOS) and polls the loopback URL when
app_start_cmd is provided. Without it, the reviewed Playwright configuration must
manage its own local webServer. Never use production endpoints or credentials.
Process groups are terminated in finally blocks. Worktrees are not security sandboxes;
do not execute untrusted code. Use a disposable OS-level environment when necessary.

Use the actual failing JUnit IDs from red.json, rather than assuming the example ID.
The complete suite must pass on GREEN, with no new HIGH/BLOCKER policy violation.
The adapter retains counts, not raw browser logs, screenshots or network payloads.

For actual console/page/network event counts, extend your committed Playwright fixture:

~~~js
const { test: base, expect } = require('@playwright/test');
const test = process.env.VERIOPS_PLAYWRIGHT_DIAGNOSTICS
  ? require(process.env.VERIOPS_PLAYWRIGHT_DIAGNOSTICS).withVeriOpsDiagnostics(base)
  : base;
module.exports = { test, expect };
~~~

Tests import the extended fixture. Without it, evidence explicitly reports only
JUnit failure categories. Diagnostic event counts alone do not fail a test: write
assertions for the browser behavior you need to enforce.

~~~bash
veriops heal --root /path/to/repo --recipe /path/to/recipe.json --output /tmp/verified-run
python -m veriops.proposals qa-plan --root /path/to/repo --file src/service.py \
  --finding "Describe the committed reproduction" --adapter pytest \
  --expected-failure 'tests.veriops_audit.test_service::test_service' \
  --output /tmp/qa-plan --send-source --trust-execution
~~~

For Playwright plans pass --adapter playwright --qa-config /path/to/reviewed-recipe.json.
Configure VERIOPS_AI_BASE_URL, VERIOPS_AI_MODEL, and optional VERIOPS_AI_API_KEY
before requesting an AI plan. Review selected code for secrets. A real RED run
precedes the provider request; only scope-checked, policy-clean, complete GREEN
verification produces VERIFIED and a SHA-256-bound patch. No automatic application.

### Local MCP server for coding agents

~~~bash
python -m veriops.mcp_server --root /path/to/repo --policy-pack hipaa_phi,tenant_isolation
veriops init-guardrails --root /path/to/repo
~~~

The default MCP mode is static and read-only. Add --trust-execution only for a
trusted checkout. For actual verified fix recommendations also specify a locally
reviewed --recipe and --send-source; configure the AI provider first. Without
these prerequisites the tool returns grounded steps, not a fabricated verified patch.
A regression-only pass never exports a verified fix. Full test execution cannot be
narrowed by a test selector. The original enterprise MCP bridge is preserved when
--root is omitted.

Codex CLI (using the Python interpreter from the installed VeriOps environment):

~~~bash
codex mcp add veriops -- /absolute/path/to/.venv/bin/python -m veriops.mcp_server --root /absolute/path/to/repo
~~~

Cursor configuration (mcpServers) or VS Code MCP configuration (servers):

~~~json
{
  "mcpServers": {
    "veriops": {
      "command": "/absolute/path/to/.venv/bin/python",
      "args": ["-m", "veriops.mcp_server", "--root", "/absolute/path/to/repo"]
    }
  }
}
~~~

For VS Code use the top-level key "servers" and set the entry's "type" to "stdio".
These are configuration examples, not claims of tested installation in those clients.
Use init-guardrails --write to explicitly create missing AGENTS.md and .cursorrules;
existing instructions are never overwritten. The default prints the snippet.

The local dashboard adds Compliance, Diff Guardrail Sandbox and structured QA plan
viewing. GET /api/policies and POST /api/guardrail/audit-diff use the existing
Host/Origin checks and optional role tokens. The diff endpoint accepts a registered
project ID and a bounded unified diff; it cannot execute arbitrary commands.
