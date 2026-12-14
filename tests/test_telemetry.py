from veriops.telemetry import RequestMetrics

def test_metrics_fixed_cardinality_and_histogram():
    m=RequestMetrics()
    m.observe(200,.02);m.observe(503,2);m.observe(None,.001)
    result=m.prometheus().decode()
    assert 'veriops_http_requests_total{status_class="2xx"} 1' in result
    assert 'veriops_http_requests_total{status_class="5xx"} 1' in result
    assert 'veriops_http_request_duration_seconds_bucket{le="+Inf"} 3' in result
    assert "veriops_http_request_duration_seconds_count 3" in result


def test_zero_traffic_metrics_have_all_fixed_status_classes():
    m=RequestMetrics()
    result=m.prometheus().decode()
    for label in ("1xx","2xx","3xx","4xx","5xx","other"):
        assert 'veriops_http_requests_total{status_class="%s"} 0'%label in result

def test_concurrent_metrics_do_not_lose_observations():
    from concurrent.futures import ThreadPoolExecutor
    m=RequestMetrics()
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda i:m.observe(200 if i%2 else 503,.025),range(400)))
    result=m.prometheus().decode()
    assert 'veriops_http_requests_total{status_class="2xx"} 200' in result
    assert 'veriops_http_requests_total{status_class="5xx"} 200' in result
    assert 'veriops_http_request_duration_seconds_bucket{le="+Inf"} 400' in result
