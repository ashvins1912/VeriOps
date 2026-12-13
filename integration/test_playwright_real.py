"""Real browser QA adapter integration; run after installing frontend Playwright browsers."""
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tests"))
from test_playwright_adapter import make_target,run_replay

def test_real_playwright_red_green(tmp_path):
    root=make_target(tmp_path)
    repo=Path(__file__).resolve().parents[1]
    package=repo/"frontend/node_modules/@playwright/test"
    cli=repo/"frontend/node_modules/.bin/playwright"
    assert package.is_dir() and cli.is_file(),"Install the frontend and Playwright browsers first."
    (root/"tests").mkdir()
    (root/"playwright.config.cjs").write_text("module.exports = {testDir:'./tests',workers:1,retries:0,timeout:10000};\n")
    import json
    (root/"tests/title.spec.cjs").write_text("const {test:base,expect}=require("+json.dumps(str(package))+");\nconst {withVeriOpsDiagnostics}=require(process.env.VERIOPS_PLAYWRIGHT_DIAGNOSTICS);\nconst test=withVeriOpsDiagnostics(base);\ntest('title matches',async ({page})=>{await page.goto(process.env.VERIOPS_BASE_URL);await page.evaluate(()=>console.error('synthetic confidential log'));await page.route('**/qa-failure',r=>r.abort());await page.evaluate(()=>fetch('/qa-failure').catch(()=>{}));await expect(page).toHaveTitle('ok');});\n")
    run_replay(tmp_path,root,[str(cli),"test"])
    report=json.loads((tmp_path/"verification/green.json").read_text())
    summary=report["browser_failure_summary"]
    assert summary["diagnostic_samples"]>=1
    assert summary["browser_events"]["console_errors"]>=1
    assert summary["browser_events"]["failed_requests"]>=1
    assert "synthetic confidential log" not in json.dumps(report)
