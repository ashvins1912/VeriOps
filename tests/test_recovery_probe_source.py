import ast
from pathlib import Path

def test_recovery_probes_have_balanced_dollar_quoting():
    script=Path(__file__).resolve().parents[1]/"scripts"/"postgres_recovery_qa.py"
    calls=[node.args[1].value for node in ast.walk(ast.parse(script.read_text())) if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=="sql" and len(node.args)>1 and isinstance(node.args[1],ast.Constant) and isinstance(node.args[1].value,str) and node.args[1].value.startswith("DO ")]
    assert len(calls)==2
    for probe in calls:
        assert probe.startswith("DO "+("$"*2)+" BEGIN")
        assert probe.endswith("END "+("$"*2)+";")
        assert probe.count("$"*2)==2
    assert any("unique_violation" in probe and "check_violation" in probe for probe in calls)
