"""Synthetic Python binding evidence, not whole-program runtime proof."""
import pytest
from veriops import semantic_index as semantic
from veriops import compiler_index
REV="a"*40

def index(monkeypatch, files):
    monkeypatch.setattr(semantic,"tracked",lambda *args:(REV,list(files.items()),0))
    monkeypatch.setattr(compiler_index,"compiler_index",lambda *args:{"dependencies":[]})
    return semantic.index(".",REV)

def test_unambiguous_calls_and_dependency_edges(monkeypatch):
    result=index(monkeypatch,{"src/pkg/target.py":"def run():\n    pass\n",
        "src/pkg/client.py":"from .target import run\ndef caller():\n    run()\n"})
    assert [(c["caller"],c["target_symbol"]) for c in result["calls"]]==[("caller","run")]
    assert result["imports"]==[{"from":"src/pkg/client.py","to":"src/pkg/target.py"}]

@pytest.mark.parametrize("source",[
    "from pkg.target import run\nfrom external import run\ndef caller():\n    run()\n",
    "from pkg.target import run\nif flag:\n    run=other\ndef caller():\n    run()\n",
    "from pkg.target import run\nfrom external import *\ndef caller():\n    run()\n",
    "from pkg.target import run\ndef caller():\n    try:\n        pass\n    except Exception as run:\n        pass\n    run()\n",
    "from pkg.target import run\ndef caller():\n    match value:\n        case {'x': run}:\n            pass\n    run()\n",
])
def test_ambiguous_source_bindings_abstain(monkeypatch,source):
    result=index(monkeypatch,{"src/pkg/target.py":"def run():\n    pass\n","src/pkg/client.py":source})
    assert result["calls"]==[]
    assert result["unresolved_calls"]>=1

@pytest.mark.parametrize("target",[
    "def run():\n    pass\nrun=external\n",
    "def run():\n    pass\nif flag:\n    run=external\n",
    "@decorate\ndef run():\n    pass\n",
    "def run():\n    pass\nfrom external import *\n",
])
def test_ambiguous_target_bindings_abstain(monkeypatch,target):
    result=index(monkeypatch,{"src/pkg/target.py":target,
        "src/pkg/client.py":"from .target import run\ndef caller():\n    run()\n"})
    assert result["calls"]==[]

def test_relative_import_cannot_escape_package(monkeypatch):
    result=index(monkeypatch,{"src/target.py":"def run():\n    pass\n",
        "src/pkg/client.py":"from ..target import run\ndef caller():\n    run()\n"})
    assert result["calls"]==[] and result["imports"]==[]
