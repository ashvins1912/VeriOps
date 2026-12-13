"""Run a trusted recipe against an isolated Git worktree, never the live checkout."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from .discovery import write_map
from .adapters import native_run, source_allowed, ADAPTERS

class GateError(RuntimeError):
    pass

def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True).stdout.strip()

def pytest_run(root, output, name, paths):
    xml = output / f"{name}.xml"
    xml.unlink(missing_ok=True)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root / "src")
    result = subprocess.run([sys.executable, "-m", "pytest", "-q", *paths, f"--junitxml={xml}"], cwd=root, env=env, capture_output=True, text=True, timeout=120)
    # Persist counts and identifiers, not raw potentially sensitive test output.
    if not xml.is_file():
        raise GateError(f"{name}: pytest did not produce evidence (exit {result.returncode})")
    cases = ET.parse(xml).findall(".//testcase")
    def names(tag):
        return sorted(f"{c.get('classname')}::{c.get('name')}" for c in cases if c.find(tag) is not None)
    evidence = {"exit_code": result.returncode, "tests": len(cases), "test_ids": sorted(f"{c.get('classname')}::{c.get('name')}" for c in cases), "failures": names("failure"), "errors": names("error"), "skipped": names("skipped")}
    xml.unlink()
    (output / f"{name}.json").write_text(json.dumps(evidence, indent=2) + "\n")
    return evidence

def heal(root, recipe, output):
    root, recipe, output = map(lambda p: Path(p).resolve(), (root, recipe, output))
    output.mkdir(parents=True, exist_ok=True)
    config = json.loads(recipe.read_text())
    adapter = config.get("adapter", "pytest")
    if adapter not in ADAPTERS:
        raise GateError("unsupported test adapter")
    ref = config["baseline_ref"]
    if not isinstance(ref, str) or len(ref) != 40 or any(c not in "0123456789abcdef" for c in ref):
        raise GateError("baseline_ref must be a full commit SHA")
    expected = sorted(config["expected_failures"])
    if not expected or len(expected) != len(set(expected)):
        raise GateError("unique expected failures required")
    patch = (recipe.parent / config["patch"]).resolve()
    if not patch.is_relative_to(recipe.parent) or not patch.is_file():
        raise GateError("patch must be inside recipe directory")
    summary = {"baseline_ref": ref, "status": "blocked", "adapter": adapter}
    # Never leave a stale verified patch in an output directory on a failed rerun.
    for name in ("verified.patch", "summary.json", "red.json", "green.json", "system-map.before.json", "system-map.json"):
        (output / name).unlink(missing_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="veriops-") as temp:
            checkout = Path(temp) / "checkout"
            git(root, "worktree", "add", "--detach", str(checkout), ref)
            try:
                before = write_map(checkout, output / "system-map.before.json")
                if before["parse_errors"]:
                    raise GateError("discovery encountered parse errors")
                red = pytest_run(checkout, output, "red", ["tests/veriops_audit/"]) if adapter == "pytest" else native_run(checkout, output, "red", adapter)
                summary["red"] = red
                if red["exit_code"] != 1 or red["errors"] or red["skipped"] or red["failures"] != expected:
                    raise GateError("RED gate: expected exactly the declared failing tests, without errors or skips")
                # Validate the patch footprint before applying it. No changes to tests or CI.
                stats = git(checkout, "apply", "--numstat", str(patch)).splitlines()
                if not stats or any(len(line.split("\t")) != 3 or not source_allowed(line.split("\t")[2], adapter) for line in stats):
                    raise GateError("candidate patch must modify src/ only")
                git(checkout, "apply", "--check", str(patch))
                git(checkout, "apply", "--index", str(patch))
                changed = git(checkout, "diff", "--cached", "--name-only").splitlines()
                if not changed or any(not source_allowed(p, adapter) for p in changed):
                    raise GateError("unexpected changed paths")
                # Do not allow creation of symlinks, executable files, or submodules by a patch.
                for line in git(checkout, "diff", "--cached", "--raw", "--no-renames").splitlines():
                    modes = line.split()[:2]
                    if len(modes) != 2 or any(mode.lstrip(":") not in {"000000", "100644", "100755"} for mode in modes) or (modes[1] == "100755" and modes[0] != ":100755"):
                        raise GateError("unexpected patch file mode")
                candidate_diff = git(checkout, "diff", "--cached", "--binary")
                after = write_map(checkout, output / "system-map.json")
                if after["parse_errors"]:
                    raise GateError("patched source has parse errors")
                green = pytest_run(checkout, output, "green", []) if adapter == "pytest" else native_run(checkout, output, "green", adapter)
                summary["green"] = green
                if green["exit_code"] != 0 or green["errors"] or green["failures"] or green["skipped"] or not set(red["test_ids"]).issubset(green["test_ids"]):
                    raise GateError("GREEN gate: complete suite must pass without skips")
                if git(checkout, "diff", "--cached", "--binary") != candidate_diff or git(checkout, "diff", "--name-only") or git(checkout, "ls-files", "--others", "--exclude-standard"):
                    raise GateError("test execution unexpectedly modified the worktree")
                summary.update(status="verified", changed_files=changed, diff_stat=git(checkout, "diff", "--cached", "--stat"))
                (output / "verified.patch").write_text(git(checkout, "diff", "--cached", "--binary") + "\n")
            finally:
                git(root, "worktree", "remove", "--force", str(checkout))
    except Exception as exc:
        summary.update(status="blocked", error=str(exc) if isinstance(exc, GateError) else type(exc).__name__)
        (output / "verified.patch").unlink(missing_ok=True)
        raise
    finally:
        (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary
