# QA deployment and verification runbook

## Current scope

The enterprise profile is a **read-only scanning** control plane and worker, not an internet-ready autonomous execution service. QA can use a dedicated local PostgreSQL or Docker Compose. No seeded tenants, credentials, repos or findings. No real provider or GitHub App account is bundled. The CI environment runs a disposable PostgreSQL service and real Git fixtures; external live integrations require a separately authorized staging account.

## Local Docker quick start

For the single-container local dashboard, follow the root [README](../README.md#quick-start--docker-recommended). No PostgreSQL or secrets are required for startup. The default Docker build now selects the local profile. The QA Compose manifest explicitly selects the enterprise build target for migrations, API and worker; do not substitute the local image for these services.

## QA environment using Docker

Install Docker with Compose, Git and create a directory of authorized real checkouts. Generate a disposable DB password and use it consistently in the DSN. Example shell commands below use generated hex (URL-safe) and no default password.

~~~bash
export VERIOPS_QA_DB_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
export VERIOPS_QA_DATABASE_URL="postgresql://veriops:$VERIOPS_QA_DB_PASSWORD@db:5432/veriops"
export VERIOPS_QA_REPOSITORIES="/absolute/path/to/approved-repositories"
docker compose -f compose.qa.yml up -d --build
docker compose -f compose.qa.yml ps
docker compose -f compose.qa.yml exec api python -m veriops.enterprise key-create qa-tenant --role operator
docker compose -f compose.qa.yml exec api python -m veriops.enterprise project-add qa-tenant actual-project /repositories/your-repo
~~~

Use a repository path relative to the mounted root. Git repositories and directories must be readable by UID 10001 inside the container; use a dedicated QA copy rather than relaxing permissions on sensitive workspaces. The API and worker are separate containers, non-root, read-only root filesystem, with a read-only repo mount. This is not an execution sandbox and does not execute customer tests. The database uses a QA volume. API binds host loopback on port 8080. Do not use this manifest as public production infrastructure.

Open http://127.0.0.1:8080/enterprise, connect with the issued token, select the actual project and queue a scan. Check worker logs, job status and evidence. Stop with docker compose -f compose.qa.yml down. Delete the volume only when deliberately discarding QA data. Never point QA at a production DSN.

## Automated QA

~~~bash
python -m pip install -e '.[test,enterprise,mcp]'
python -m pytest -q
python -m pytest -q integration/test_native.py  # requires Node, Maven, Gradle and JDK
npm --prefix frontend install
npm --prefix frontend run build
npm --prefix frontend exec -- playwright install chromium
export VERIOPS_QA_DSN='DEDICATED_DISPOSABLE_QA_POSTGRES_DSN'
VERIOPS_QA_BROWSER=1 python -m pytest -q integration/test_enterprise_qa.py
~~~

The last command creates real temporary Git repos, generated keys and tenant records in the QA DB. It is not safe to run against production. It verifies authentication, role isolation, cross-tenant denial, idempotency conflicts and concurrency, signed PR event ingestion, worker claim/recovery/fencing, actual HTTP client, MCP SDK session and browser. GitHub CI runs the same dedicated PostgreSQL test. Record the exact commit SHA and CI job conclusion. A skipped QA test is not a pass.

## Promotion gates

1. Regression, native toolchains, frontend build and browser tests exit 0.
2. Dedicated QA PostgreSQL, real HTTP/MCP and enterprise browser tests exit 0.
3. Verify no runtime fixtures, test keys or hardcoded findings appear in clean tenant.
4. For staging only, authorize and exercise real IdP, GitHub App, model provider, and sandbox infrastructure. No such credentials or infrastructure are supplied by this repo.
5. For production, require secure sandbox execution, RLS, SSO, quotas, secrets manager, telemetry, backup restore, supply-chain controls and a security review. Rehearse rollback and establish SLOs. See enterprise roadmap.
