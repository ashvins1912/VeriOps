import json
import pytest
from veriops.execution_binding import review_recipe,verify_recipe
from veriops.proposals import create_proposal
from test_universal import fixture
from veriops.projects import revision

def test_recipe_and_patch_binding_rejects_drift(tmp_path):
    ref="a"*40
    recipe=tmp_path/"recipe.json"
    recipe.write_text(json.dumps({"baseline_ref":ref,"patch":"candidate.patch","adapter":"pytest"}))
    patch=tmp_path/"candidate.patch";patch.write_text("reviewed\n")
    config,raw,binding=review_recipe(recipe,ref)
    assert verify_recipe(recipe,binding)==(config,raw)
    patch.write_text("changed\n")
    with pytest.raises(ValueError,match="changed"):
        verify_recipe(recipe,binding)
    patch.write_text("reviewed\n")
    recipe.write_text(json.dumps({**config,"adapter":"node"}))
    with pytest.raises(ValueError,match="changed"):
        verify_recipe(recipe,binding)

def test_proposal_rejects_unreviewed_revision_before_provider(tmp_path):
    root=fixture(tmp_path/"repo",{"src/a.py":"x=1\n"})
    with pytest.raises(ValueError,match="revision changed"):
        create_proposal(root,tmp_path/"result","test",["src/a.py"],"Check x",expected_ref="0"*40)
    assert not (tmp_path/"result").exists()
