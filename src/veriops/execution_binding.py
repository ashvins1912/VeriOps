"""Bind explicitly registered managed recipes to exact configuration and patch bytes."""
import hashlib
import json
from pathlib import Path
from .security import evidence_path,redact_secrets

def bounded(path,limit):
    with path.open("rb") as stream:
        data=stream.read(limit+1)
    if len(data)>limit:raise ValueError("Reviewed recipe or patch exceeds budget.")
    return data

def review_recipe(recipe,ref):
    recipe=Path(recipe).resolve(strict=True)
    raw=bounded(recipe,256*1024)
    config=json.loads(raw)
    if not isinstance(config,dict) or config.get("baseline_ref")!=ref or not isinstance(config.get("patch"),str):
        raise ValueError("Recipe must target the reviewed revision and name a patch.")
    patch=evidence_path(recipe.parent,recipe.parent/config["patch"])
    data=bounded(patch,2*1024*1024)
    if redact_secrets(raw.decode("utf-8"))!=raw.decode("utf-8") or redact_secrets(data.decode("utf-8"))!=data.decode("utf-8"):
        raise ValueError("Sensitive recipe or patch refused.")
    return config,data,{"revision":ref,"recipe_sha256":hashlib.sha256(raw).hexdigest(),"patch_sha256":hashlib.sha256(data).hexdigest()}

def verify_recipe(recipe,receipt):
    if not isinstance(receipt,dict) or set(receipt)!={"revision","recipe_sha256","patch_sha256"}:
        raise ValueError("Register a reviewed recipe and patch again to bind their digests.")
    config,patch,current=review_recipe(recipe,receipt["revision"])
    if current!=receipt:raise ValueError("Reviewed recipe or patch changed; review and register again.")
    return config,patch
