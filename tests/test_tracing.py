import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from veriops.tracing import TraceService,configured_trace,mark_http

def test_trace_parent_and_no_exception_payload():
    provider=TracerProvider();exporter=InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracing=TraceService(provider)
    try:
        with tracing.span("http.request") as span:
            mark_http(span,200,"a"*32)
            parent=tracing.capture()
        with pytest.raises(ValueError):
            with tracing.span("scan.execute",parent):
                raise ValueError("synthetic sensitive message")
        one,two=exporter.get_finished_spans()
        assert one.context.trace_id==two.context.trace_id and two.parent.span_id==one.context.span_id
        assert dict(one.attributes)=={"http.response.status_code":200,"veriops.request_id":"a"*32}
        assert not two.events and not two.attributes
        assert tracing.capture() is None
    finally:tracing.shutdown()

def test_disabled_and_insecure_collector(monkeypatch):
    monkeypatch.delenv("VERIOPS_OTLP_HTTP_ENDPOINT",raising=False)
    trace=configured_trace("test")
    with trace.span("http.request") as span:assert span is None
    assert trace.capture() is None
    monkeypatch.setenv("VERIOPS_OTLP_HTTP_ENDPOINT","http://remote.example.invalid/v1/traces")
    with pytest.raises(ValueError):configured_trace("test")


def test_qa_span_is_fixed_and_does_not_accept_user_operation_names():
    trace=TraceService()
    with trace.span("qa.execute") as span:assert span is None
    with pytest.raises(ValueError):
        with trace.span("qa.execute.tenant-private"):pass
