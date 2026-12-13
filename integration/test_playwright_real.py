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
    (root/"tests/title.spec.cjs").write_text("const {test,expect}=require("+json.dumps(str(package))+");\ntest('title matches',async ({page})=>{await page.goto(process.env.VERIOPS_BASE_URL);await expect(page).toHaveTitle('ok');});\n")
    run_replay(tmp_path,root,[str(cli),"test"])
