import sqlite3
import pytest
from veriops.store import StateStore
from veriops.state_backup import backup_state,recovery_drill

def test_backup_restore_drill_preserves_metadata_without_overwrite(tmp_path):
    source=tmp_path/"state.sqlite"
    state=StateStore(source)
    with state.edit_projects("fixture") as projects:
        projects["example"]={"id":"example","root":"/synthetic"}
    state.save_run("fixture",{"id":"a"*32,"project_id":"example","status":"scanned","created_at":"2026-01-01"})
    folder=tmp_path/"backups";folder.mkdir(mode=0o700)
    path=folder/"backup.sqlite"
    evidence=backup_state(source,path)
    restored=recovery_drill(path,evidence["sha256"])
    assert restored["valid"] and restored["counts"]["projects"]==1 and restored["counts"]["runs"]==1
    assert restored["audit_head"]==state.audit_integrity()["head_digest"]
    with pytest.raises(FileExistsError):backup_state(source,path)
    with pytest.raises(ValueError,match="digest"):recovery_drill(path,"0"*64)
    assert state.projects("fixture")["example"]["root"]=="/synthetic"

def test_backup_refuses_corrupt_payload(tmp_path):
    source=tmp_path/"state.sqlite"
    state=StateStore(source)
    with state.edit_projects("fixture") as projects:
        projects["example"]={"id":"example","root":"/synthetic"}
    with sqlite3.connect(source) as conn:conn.execute("UPDATE projects SET digest='wrong'")
    folder=tmp_path/"backups";folder.mkdir(mode=0o700)
    path=folder/"backup.sqlite"
    with pytest.raises(ValueError):backup_state(source,path)
    assert not path.exists()
