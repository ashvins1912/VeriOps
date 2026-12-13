from veriops.telemetry import RequestMetrics

def test_metrics_fixed_cardinality_and_histogram():
    m=RequestMetrics()
    m.observe(200,.02);m.observe(503,2);m.observe(None,.001)
    result=m.prometheus().decode()
    assert 'veriops_http_requests_total{status_class="2xx"} 1' in result
    assert 'veriops_http_requests_total{status_class="5xx"} 1' in result
    assert 'veriops_http_request_duration_seconds_bucket{le="+Inf"} 3' in result
    assert "veriops_http_request_duration_seconds_count 3" in result
