import os
import pytest
from veriops.adapters import native_run
from test_universal import fixture

@pytest.mark.skipif(not os.getenv("VERIOPS_TEST_SANDBOX_IMAGE"),reason="Approved Docker image required")
def test_offline_node_red_green(tmp_path,monkeypatch):
    root=fixture(tmp_path/"repo",{"src/value.js":"module.exports=()=>1;\n","test/value.test.js":"const test=require('node:test'); const assert=require('node:assert/strict'); test('value',()=>assert.equal(require('../src/value')(),2));\n"})
    monkeypatch.setenv("VERIOPS_EXECUTION_MODE","docker")
    red=native_run(root,tmp_path/"out","red","node")
    assert red["exit_code"]!=0 and len(red["failures"])==1
    (root/"src/value.js").write_text("module.exports=()=>2;\n")
    green=native_run(root,tmp_path/"out","green","node")
    assert green["exit_code"]==0 and green["test_ids"]==red["test_ids"]

@pytest.mark.skipif(not os.getenv("VERIOPS_TEST_SANDBOX_IMAGE"),reason="Approved Docker image required")
def test_offline_browser_red_green(tmp_path,monkeypatch):
    root=fixture(tmp_path/"repo",{
        "index.html":"<title>bad</title>",
        "playwright.config.cjs":"module.exports={testDir:'./tests',workers:1,retries:0,timeout:10000};",
        "tests/title.spec.cjs":"const {test,expect}=require('@playwright/test'); test('title',async ({page})=>{await page.goto(process.env.VERIOPS_BASE_URL);await expect(page).toHaveTitle('ok',{timeout:1000});});"
    })
    monkeypatch.setenv("VERIOPS_EXECUTION_MODE","docker")
    cfg={"base_url":"http://127.0.0.1:32117/","app_start_cmd":["python","-m","http.server","32117","--bind","127.0.0.1"],"playwright_cmd":["node","/app/frontend/node_modules/playwright/cli.js","test"]}
    red=native_run(root,tmp_path/"out","red","playwright",cfg)
    assert red["exit_code"]!=0 and len(red["failures"])==1
    (root/"index.html").write_text("<title>ok</title>")
    green=native_run(root,tmp_path/"out","green","playwright",cfg)
    assert green["exit_code"]==0 and green["test_ids"]==red["test_ids"]
