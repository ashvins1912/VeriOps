import json
import runpy
from pathlib import Path
import pytest

summarize=runpy.run_path(str(Path(__file__).resolve().parents[1]/"scripts"/"image_security_summary.py"))["summarize"]
REV="a"*40

def fixture(root):
    (root/"source-sha.txt").write_text(REV+"\n")
    for i,(profile,types) in enumerate((("local",("debian","node-pkg","python-pkg")),("enterprise",("debian","python-pkg")),("jvm",("ubuntu","jar")))):
        ident="sha256:"+str(i)*64
        (root/(profile+"-image-id.txt")).write_text(ident)
        groups=[{"Class":"os-pkgs" if n in ("debian","ubuntu") else "lang-pkgs","Type":n,"Vulnerabilities":[]} for n in types]
        (root/(profile+"-vulnerabilities.json")).write_text(json.dumps({"ArtifactType":"container_image","ArtifactName":"veriops:security-"+profile,"Metadata":{"ImageID":ident},"Results":groups}))
        (root/(profile+"-sbom.json")).write_text(json.dumps({"bomFormat":"CycloneDX","components":[{"name":"fixture"}]}))

def test_image_security_summary_counts_rows_without_double_claiming_ids(tmp_path):
    fixture(tmp_path)
    assert summarize(tmp_path,REV)["passed"]
    for name in ("local","enterprise"):
        p=tmp_path/(name+"-vulnerabilities.json")
        data=json.loads(p.read_text())
        data["Results"][0]["Vulnerabilities"]=[{"VulnerabilityID":"CVE-fixture","PkgName":"example","Severity":"CRITICAL","FixedVersion":"2"}]
        p.write_text(json.dumps(data))
    result=summarize(tmp_path,REV)
    assert not result["passed"]
    assert result["totals"]=={"high":0,"critical":2,"finding_rows":2,"fixed_version_listed":2,"no_fixed_version_listed":0,"distinct_advisory_ids":1}

def test_image_security_summary_rejects_missing_coverage_and_identity(tmp_path):
    fixture(tmp_path)
    p=tmp_path/"local-vulnerabilities.json"
    original=json.loads(p.read_text())
    altered={**original,"Results":original["Results"][:1]}
    p.write_text(json.dumps(altered))
    with pytest.raises(ValueError,match="coverage"):summarize(tmp_path,REV)
    altered={**original,"Metadata":{"ImageID":"sha256:"+"f"*64}}
    p.write_text(json.dumps(altered))
    with pytest.raises(ValueError,match="identity"):summarize(tmp_path,REV)
    p.write_text(json.dumps(original))
    with pytest.raises(ValueError,match="revision"):summarize(tmp_path,"b"*40)
