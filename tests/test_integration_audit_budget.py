"""Bounded integration analysis; no real repositories or network calls."""
import pytest
from veriops import integration_audit as audit

REV="a"*40

class Registry:
    def get(self, ident):
        return {"root":"."}

def run(monkeypatch,source,routes=(),consumers=()):
    monkeypatch.setattr(audit,"tracked",lambda *args:(REV,[("client.js",source)],0))
    return audit.analyze(Registry(),["selected"],{"selected":{"revision":REV,"routes":list(routes),"consumers":list(consumers)}})

def route(path,method="GET"):
    return {"path":path,"method":method,"file":"routes.py","line":1}

def test_indexed_integration_preserves_literal_dynamic_and_event_links(monkeypatch):
    result=run(monkeypatch,"\nfetch('/users/42');\nfetch('/health');\nfetch('/missing');\nclient.publish('topic');",
               [route("/users/{id}"),route("/health"),route("/health","POST")],
               [{"topic":"topic","file":"worker.py","line":3}])
    assert [c["line"] for c in result["calls"]]==[2,3,4]
    assert [(e["protocol"],e["contract"]) for e in result["edges"]]==[("HTTP","/users/42"),("HTTP","/health"),("event","topic")]
    assert len(result["findings"])==1 and result["findings"][0]["line"]==4

def test_comparison_budget_fails_closed(monkeypatch):
    monkeypatch.setattr(audit,"MAX_COMPARISONS",1)
    with pytest.raises(audit.IntegrationBudgetExceeded,match="comparison budget"):
        run(monkeypatch,"fetch('/x');",[route("/{a}"),route("/{b}")])

def test_evidence_budget_not_swallowed_by_invalid_url_handler(monkeypatch):
    monkeypatch.setattr(audit,"MAX_RECORDS",2)
    with pytest.raises(audit.IntegrationBudgetExceeded,match="evidence budget"):
        run(monkeypatch,"fetch('/a');fetch('/b');fetch('/c');")

def test_event_fanout_budget_fails_closed(monkeypatch):
    monkeypatch.setattr(audit,"MAX_RECORDS",5)
    with pytest.raises(audit.IntegrationBudgetExceeded,match="evidence budget"):
        run(monkeypatch,"client.publish('topic');client.publish('topic');client.publish('topic');",
            consumers=[{"topic":"topic","file":"worker.py","line":1},{"topic":"topic","file":"worker.py","line":2}])
