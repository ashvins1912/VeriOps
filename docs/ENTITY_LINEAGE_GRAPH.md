# T-17 — Revision-bound entity lineage graph

This independent graph engine extends the existing fullstack lineage analyzer
without changing its manifest or output. It is a declared static contract
graph, not a runtime digital twin or a whole-program call graph.

## Configuration

Commit `veriops-entity-lineage.json` to the reviewed repository. Each link
requires an explicit route, frontend request/response, API handler/models,
service function, SQLAlchemy model and DB table mapping. Event producer and
consumer schemas are optional and are reported as not configured when absent.

```json
{
  "version": 1,
  "links": [
    {
      "id": "orders",
      "method": "POST",
      "route": "/orders",
      "ui": {"file": "frontend/order.ts", "request": "OrderRequest", "response": "OrderView"},
      "api": {"file": "backend/order.py", "handler": "create_order", "request": "OrderRequest", "response": "OrderResponse"},
      "service": {"file": "backend/service.py", "function": "persist"},
      "orm": {"file": "backend/models.py", "model": "Order", "fields": {"name": "display_name"}},
      "db": {"file": "db/orders.sql", "table": "orders", "fields": {"name": "name"}},
      "event": {"producer": "events/producer.json", "consumer": "events/consumer.json"}
    }
  ]
}
```

The ORM mapping uses API field to ORM attribute; the DB mapping uses API field
to column. Both maps must select the same API fields. A supported model uses
a direct `Base` class, literal `__tablename__`, flat
`Mapped[str]`/other supported scalar annotations and `mapped_column`
with optional explicit column name and Boolean nullable, primary_key or unique
flags. No ORM instance, SQL statement or repository source is executed.

The API-to-service and service-to-ORM edges require a unique direct call in
a top-level function-body statement, with an unambiguous local or absolute
from-import binding. A service function's call must satisfy supported
positional/keyword and async/await syntax. These are direct static candidates,
not proof of execution or actual runtime binding. Dynamic dispatch, relative
imports, inheritance, decorators on services/models, runtime model resolution
and arbitrary ORM relationship expressions are deliberately unsupported.

## Graph

```mermaid
flowchart LR
  UI[Frontend route and fields] -->|Declared route and request fields| API[API handler and DTO fields]
  API -->|Direct static call candidate| S[Service function]
  S -->|Direct static constructor candidate| O[ORM model and attributes]
  O -->|Declared table and columns| D[SQL CREATE TABLE]
  API -->|Declared field mapping| O
  API -->|Declared response fields| UI
  S -->|Manifest declaration only| P[Event producer schema]
  P -->|Declared event fields| C[Event consumer schema]
```

Every node is revision-bound and includes a file, exact one-based source line,
SHA-256 of the committed UTF-8 source bytes and coordinate digest. Node identity
binds the entire node body. Edges bind endpoints, link ID, relationship class,
source coordinates, and call-site coordinate where available. Graph identity is
the canonical report digest. The report exposes only structural metadata, not
raw source bodies. Sensitive-looking metadata is refused rather than silently
rewritten after hashing; this is not a comprehensive DLP guarantee.

Multiple links share identical node identities, but each edge retains its link
identity. Missing or ambiguous links remain in unresolved. Unsupported links
publish no partial nodes or edges; successfully analyzed other links are
preserved. Unmatched contract fields are explicitly reported. A limit hit
preserves prior completed links and accounts for unprocessed links.

## Run and verify

```bash
python -m veriops.lineage_graph_engine --root /path/to/repository --revision FULL_COMMIT_SHA
python -m pytest -q tests/test_lineage_graph_engine.py
```

The CLI returns 0 for complete supported scope and 3 for incomplete evidence;
neither means production approval. Consumers must check graph integrity against
independently trusted revision and source artifacts.

Budgets: 24 links, 128 selected source files, 256 KiB per blob, 2 MiB selected
source bytes, 20,000 enumerated tree entries, 20,000 AST nodes per Python source,
2,000 graph nodes, 3,000 graph edges, 2 MiB canonical report. Git metadata is
obtained through the existing AnalysisContext/blob reader (its tree capture
uses a subprocess timeout; the enumeration cap does not bound allocation of
the initial tree response). Large/unsupported inputs fail closed. Git object
identity is checked and invalid UTF-8, unusual line separators, symlinks and
dirty worktree substitutions are not accepted as evidence.

## Acceptance and ownership

T-17 owns only lineage_graph_engine.py, its tests and this documentation.
The engine implements the supported subset, not comprehensive React, Spring,
Express, GraphQL, Prisma, Kafka runtime, SQL migration or OS sink analysis.
No compiler configuration, target imports, build, probe, gateway change, or
production mutation occurs. The 17-module v5 plan requires further adapters.
T-18, T-19, T-22, T-23, T-25, T-27 and T-30 must consume the graph with explicit
coverage limitations; never classify missing paths as unreachable solely from
absence of an edge. No shared contract or release gate has been weakened.
