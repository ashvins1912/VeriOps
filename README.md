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
