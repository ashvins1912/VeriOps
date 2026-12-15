"""Requires the explicit hash-locked native QA packages."""
import json
from veriops.deep_system import build_snapshot,analyze

def snap(project,items):return build_snapshot(project,items,0,"directory")

def test_real_js_ts_tsx_parser_and_http_integration():
    body={"type":"object","required":["quantity"],"properties":{"quantity":{"type":"integer"}}}
    api={"openapi":"3.0.3","servers":[{"url":"https://orders.example"}],"paths":{"/orders":{"post":{
        "requestBody":{"required":True,"content":{"application/json":{"schema":body}}}}}}}
    client=snap("client",[
        ("app.tsx",'const App = () => <div/>;\nfetch("https://orders.example/orders",{method:"POST",body:JSON.stringify({quantity:"two"})});'),
        ("types.ts","interface Order { quantity: number; }"),
        ("plain.js",'const a = 1;')])
    assert len(client["http_calls"])==1
    for path in ("app.tsx","types.ts","plain.js"):
        assert any(n["kind"]=="syntax" and n["location"]["file"]==path for n in client["nodes"])
    server=snap("server",[("openapi.json",json.dumps(api))])
    result=analyze([client,server])
    assert len(result["integration_links"])==1
    assert {f["rule_id"] for f in result["findings"]}=={"DSA_FIELD_TYPE","DSA_FETCH_ABORT_UNDECLARED"}
    assert all(not f["runtime_verified"] for f in result["findings"])

def test_real_tree_sitter_shadowed_fetch_and_css():
    shadow=snap("app",[("app.js",'function f(fetch) { return fetch("https://example.test/"); }')])
    assert shadow["http_calls"]==[]
    assert any(r["reason"]=="fetch_binding_or_noncall_reference" for r in shadow["coverage"])
    css=snap("styles",[("app.css",".bad { width: 1200px; height:100vh; } .good { width:1200px; max-width:100%; height:100vh; height:100dvh; }")])
    assert {f["rule_id"] for f in css["findings"]}=={"DSA_CSS_FIXED_WIDTH","DSA_CSS_VIEWPORT_HEIGHT"}
    assert len(css["findings"])==2

def test_real_z3_unsat_literal_guard():
    graph=snap("app",[("calc.py","if False:\n    a=1/0\nb=1/0\n")])
    assert len(graph["findings"])==1 and graph["findings"][0]["location"]["line"]==3
    assert any(r["reason"]=="literal_unreachable_branch_pruned" for r in graph["coverage"])


def test_real_jsx_inline_layout_leads_and_negative_controls():
    graph=snap("ui",[("view.tsx",'''const View = ({title}) => <div>
      <div style={{position:"absolute",left:0,top:0,width:100,height:40}}/>
      <div style={{position:"absolute",left:10,top:10,width:100,height:40}}/>
      <div style={{position:"absolute",left:300,top:300,width:100,height:40}}/>
      <div style={{position:"relative",zIndex:1}}>
        <div style={{position:"absolute",zIndex:100}}/>
      </div>
      <header style={{position:"relative",zIndex:5}}/>
      <span style={{width:100,overflow:"hidden"}}>{title}</span>
      <span style={{width:100,overflow:"hidden",textOverflow:"ellipsis"}}>{title}</span>
    </div>;''')])
    rows=graph["findings"]
    assert {f["rule_id"] for f in rows}=={"DSA_JSX_INLINE_OVERLAP","DSA_JSX_STACKING_CONTEXT","DSA_JSX_DYNAMIC_TEXT_CLIP"}
    assert len(rows)==3
    assert all(f["runtime_verified"] is False for f in rows)
    assert any(c["reason"]=="inline_layout_only_computed_cascade_and_viewport_unverified" for c in graph["coverage"])


def test_real_z3_local_integer_guard_prunes_unreachable_path():
    graph=snap("app",[("calc.py","def f():\n    x=0\n    if x!=0:\n        return 5/x\n    else:\n        return 5/x\n")])
    assert [f["location"]["line"] for f in graph["findings"] if f["rule_id"]=="DSA_LOCAL_ZERO_DIVISOR"]==[6]
    assert any(r["reason"]=="local_integer_branch_unsat" for r in graph["coverage"])


def test_bundled_native_toolchain_and_new_grammar_nodes():
    from veriops.deep_native import readiness,GRAMMARS
    report=readiness()
    assert report["bundled_ready"],report
    assert len(report["parsers"])==9
    items=[("app.go",GRAMMARS["go"][2]),("A.java",GRAMMARS["java"][2]),("page.html",GRAMMARS["html"][2]),("values.yaml",GRAMMARS["yaml"][2]),("data.json",GRAMMARS["json"][2])]
    graph=snap("app",items)
    assert not any(r["layer"]=="parser" for r in graph["coverage"]),graph["coverage"]
    for file,_ in items:
        assert any(n["kind"]=="syntax" and n["location"]["file"]==file for n in graph["nodes"])
