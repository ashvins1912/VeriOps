import hashlib
import json
import runpy
from pathlib import Path
import pytest

from veriops.performance_acceptance import evaluate

def test_performance_gate_rejects_incomplete_and_slow_evidence(tmp_path):
    report=tmp_path/"report.json";policy=tmp_path/"policy.json"
    p={"revision":"a"*40,"platform":"Linux-x86_64","min_files":10,"min_warm_samples":2,
       "max_cold_ms":200,"max_warm_p95_ms":100,"max_peak_rss_bytes":100000000,"max_cache_bytes":100000}
    policy.write_text(json.dumps(p));digest=hashlib.sha256(policy.read_bytes()).hexdigest()
    r={"revision":p["revision"],"platform":p["platform"],"process_lifetime_peak_rss_bytes":1000,
       "cache_payload_bytes":100,"samples":[{"files":10,"skipped":0,"wall_ms":v} for v in (150,20,30)]}
    def check():
        report.write_text(json.dumps(r))
        return evaluate(report,policy,digest)
    assert check()["passed"]
    r["samples"][2]["wall_ms"]=101
    assert not check()["gates"]["warm_latency"]
    r["samples"][2]["wall_ms"]=30;r["samples"][0]["skipped"]=1
    assert not check()["gates"]["complete_coverage"]
    r["samples"][0]["skipped"]=0;r["process_lifetime_peak_rss_bytes"]=None
    assert not check()["gates"]["memory"]
    r["samples"].pop()
    assert not check()["gates"]["sample_count"]
    with pytest.raises(ValueError,match="digest"):
        evaluate(report,policy,"0"*64)

def test_workflow_policy_blocks_escalation_and_yaml_extension(tmp_path):
    check=runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts"/"workflow_source_policy.py"))["check"]
    d=tmp_path/".github"/"workflows";d.mkdir(parents=True)
    file=d/"extra.yaml"
    file.write_text("permissions: {contents: read}\njobs:\n  test:\n    permissions: {contents: write}\n    steps: []\n")
    with pytest.raises(ValueError,match="permissions"):
        check(tmp_path)
    file.write_text("permissions: {contents: read}\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@v4\n")
    with pytest.raises(ValueError,match="Unpinned"):
        check(tmp_path)


def test_container_pin_policy_accepts_stages_not_mutable_images(tmp_path):
    module=runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts"/"workflow_source_policy.py"))
    (tmp_path/"docker").mkdir()
    ref="python:3.13@sha256:"+"a"*64
    (tmp_path/"Dockerfile").write_text("FROM "+ref+" AS base\nFROM base AS app\n")
    (tmp_path/"docker"/"sandbox-jvm.Dockerfile").write_text("FROM "+ref+"\n")
    (tmp_path/"compose.qa.yml").write_text("services:\n  db:\n    image: postgres:16@sha256:"+"b"*64+"\n")
    assert module["check_images"](tmp_path)==3
    (tmp_path/"Dockerfile").write_text("FROM python:3.13\n")
    with pytest.raises(ValueError,match="Unpinned container"):
        module["check_images"](tmp_path)


def test_workflow_policy_rejects_privileged_triggers_and_checkout_overrides(tmp_path):
    check=runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts"/"workflow_source_policy.py"))["check"]
    d=tmp_path/".github"/"workflows";d.mkdir(parents=True)
    f=d/"test.yml"
    tail="\npermissions: {contents: read}\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@"+"a"*40+"\n        with: {persist-credentials: false}\n"
    for event in ("pull_request_target","workflow_run"):
        f.write_text("on: {"+event+": {}}"+tail)
        with pytest.raises(ValueError,match="cross-trust"):check(tmp_path)
    f.write_text("on: push"+tail.replace("persist-credentials: false","persist-credentials: false, ref: other"))
    with pytest.raises(ValueError,match="trust override"):check(tmp_path)
    f.write_text("on: push"+tail.replace("    steps:","    container: python:3.13\n    steps:"))
    with pytest.raises(ValueError,match="Unpinned container"):check(tmp_path)


def test_security_workflow_path_filters_are_not_allowed(tmp_path):
    check=runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts"/"workflow_source_policy.py"))["check"]
    d=tmp_path/".github"/"workflows";d.mkdir(parents=True)
    path=d/"dependency-advisory-qa.yml"
    path.write_text("on:\n  push: {}\n  pull_request:\n    paths: ['constraints/**']\npermissions: {contents: read}\njobs:\n  test:\n    steps: []\n")
    with pytest.raises(ValueError,match="path filter"):check(tmp_path)
