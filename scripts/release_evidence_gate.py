"""Fail closed on the existing synthetic release evidence, not real-world accuracy."""
import json
import sys
from pathlib import Path

def require(condition,message):
    if not condition:
        raise ValueError(message)

def verify(folder):
    folder=Path(folder)
    def load(name):
        with (folder/name).open("rb") as f:
            raw=f.read(4*1024*1024+1)
        require(len(raw)<=4*1024*1024,"Oversized release evidence")
        return json.loads(raw)
    accuracy=load("accuracy.json")
    metrics=accuracy["metrics"]
    require(accuracy["dataset"]=="synthetic-smoke-v1" and accuracy["cases"]==18,"Unexpected smoke dataset")
    require(all(type(metrics[k]) is int for k in ("tp","tn","fp","fn")),"Invalid confusion counts")
    require((metrics["tp"],metrics["tn"],metrics["fp"],metrics["fn"])==(9,9,0,0),"Synthetic accuracy regression")
    scale=load("scale.json")
    require(scale["fixture_files"]==1000 and scale["full_scan_equivalent"] is True,"Incremental results differ from full scan")
    for name in ("cold","warm","incremental"):
        sample=scale[name]
        require(sample["files"]==1000 and sample["skipped"]==0,"Incomplete scale fixture")
        require(sample["tree_reads"]==1 and sample["tree_index_builds"]==1,"Shared tree regression")
    require(scale["warm"]["policy_files_reused"]==1000 and scale["incremental"]["policy_files_reused"]==999,"Incremental reuse regression")
    require(scale["incremental"]["policy_files_evaluated"]==1,"Changed source was not re-evaluated")
    print("Synthetic accuracy, shared indexing and incremental equality gates passed.")

if __name__=="__main__":
    verify(sys.argv[1])
