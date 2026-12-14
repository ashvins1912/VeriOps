"""Run a trusted recipe against an isolated Git worktree, never the live checkout."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from .discovery import write_map
from .progress import stage
from .process_tree import run_owned
from .isolated_tests import enabled as isolated_enabled,run_isolated
from .security import assert_within_base,evidence_path,redact_secrets
from .policy_engine import load_packs,new_high,gate_packs
from .adapters import native_run, source_allowed, parse_reports, ADAPTERS

class GateError(RuntimeError):
    pass

def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True).stdout.strip()

def pytest_run(root, output, name, paths):
    xml = output / f"{name}.xml"
    xml.unlink(missing_ok=True)
    allow = {"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "VIRTUAL_ENV"}
    env = {k: v for k, v in os.environ.items() if k.upper() in allow}
    env["PYTHONPATH"] = str(root / "src")
    try:
        if isolated_enabled():
            result=run_isolated(root,"pytest",xml,paths)
        else:
            result = run_owned([sys.executable, "-m", "pytest", "-q", *paths, f"--junitxml={xml}"], cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    except BaseException:
        xml.unlink(missing_ok=True)
        raise
    # Persist counts and identifiers, not raw potentially sensitive test output.
    if not xml.is_file():
        raise GateError(f"{name}: pytest did not produce evidence (exit {result.returncode})")
    try:
        evidence = parse_reports([xml], result.returncode)
    finally:
        xml.unlink(missing_ok=True)
    (output / f"{name}.json").write_text(json.dumps(evidence, indent=2) + "\n")
    return evidence

def heal(root, recipe, output, reviewed_binding=None):
    stage("prepare")
    root, recipe, output = map(lambda p: Path(p).resolve(), (root, recipe, output))
    output.mkdir(parents=True, exist_ok=True)
    for name in ("verified.patch","summary.json","system-map.before.json","system-map.json","red.json","green.json","red.xml","green.xml"):
        evidence_path(output,output/name)
    summary = {"status": "blocked"}
    # Invalidate prior results even if a new recipe fails validation.
    for name in ("verified.patch", "summary.json", "red.json", "green.json", "system-map.before.json", "system-map.json"):
        (output / name).unlink(missing_ok=True)
    try:
        if reviewed_binding is not None:
            from .execution_binding import verify_recipe
            config,bound_patch=verify_recipe(recipe,reviewed_binding)
        else:
            config = json.loads(recipe.read_text(encoding="utf-8"))
        adapter = config.get("adapter", "pytest")
        if adapter not in ADAPTERS:
            raise GateError("unsupported test adapter")
        ref = config["baseline_ref"]
        if not isinstance(ref, str) or len(ref) != 40 or any(c not in "0123456789abcdef" for c in ref):
            raise GateError("baseline_ref must be a full commit SHA")
        failures = config["expected_failures"]
        if not isinstance(failures, list) or not failures or any(not isinstance(f, str) or not f for f in failures) or len(failures) != len(set(failures)):
            raise GateError("unique expected failures required")
        expected = sorted(failures)
        patch = assert_within_base(recipe.parent,recipe.parent / config["patch"])
        if not patch.is_relative_to(recipe.parent) or not patch.is_file():
            raise GateError("patch must be inside recipe directory")
        if patch.stat().st_size > 2 * 1024 * 1024:
            raise GateError("candidate patch exceeds size limit")
        patch_bytes = bound_patch if reviewed_binding is not None else patch.read_bytes()
        configured=config.get("policy_packs")
        policy_rules=load_packs(gate_packs([*(r["pack"] for r in load_packs()),*(configured or [])]))
        summary.update(baseline_ref=ref, adapter=adapter)
        with tempfile.TemporaryDirectory(prefix="veriops-") as temp:
            checkout = Path(temp) / "checkout"
            patch = Path(temp) / "candidate.patch"
            patch.write_bytes(patch_bytes)
            git(root, "worktree", "add", "--detach", str(checkout), ref)
            try:
                stage("discovery")
                before = write_map(checkout, output / "system-map.before.json",policy_rules)
                if before["parse_errors"] or before["policy_parse_errors"] or before["policy_skipped_files"]:
                    raise GateError("discovery encountered parse errors")
                stage("red")
                red = pytest_run(checkout, output, "red", ["tests/veriops_audit/"]) if adapter == "pytest" else native_run(checkout, output, "red", adapter,config)
                summary["red"] = red
                if red["exit_code"] != 1 or red["errors"] or red["skipped"] or red["failures"] != expected:
                    raise GateError("RED gate: expected exactly the declared failing tests, without errors or skips")
                if git(checkout, "status", "--porcelain", "--untracked-files=all") or git(checkout, "rev-parse", "HEAD") != ref:
                    raise GateError("RED test execution modified the worktree")
                # Validate the patch footprint before applying it. No changes to tests or CI.
                stage("patch")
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
                from .mcp_guardrail_server import audit_staged
                summary["protected_syntax"]=audit_staged(checkout,changed)
                if not summary["protected_syntax"]["allowed"]:
                    raise GateError("Protected syntax preservation gate failed")
                candidate_diff = git(checkout, "diff", "--cached", "--binary")
                stage("policy")
                after = write_map(checkout, output / "system-map.json",policy_rules)
                if after["parse_errors"] or after["policy_parse_errors"] or after["policy_skipped_files"]:
                    raise GateError("patched source has parse errors")
                summary["new_policy_violations"]=new_high(before["policy_violations"],after["policy_violations"])
                if summary["new_policy_violations"]:
                    raise GateError("GREEN policy gate: new HIGH or BLOCKER violation")
                stage("green")
                green = pytest_run(checkout, output, "green", []) if adapter == "pytest" else native_run(checkout, output, "green", adapter,config)
                summary["green"] = green
                if green["exit_code"] != 0 or green["errors"] or green["failures"] or green["skipped"] or not set(red["test_ids"]).issubset(green["test_ids"]):
                    raise GateError("GREEN gate: complete suite must pass without skips")
                if git(checkout, "rev-parse", "HEAD") != ref or git(checkout, "diff", "--cached", "--binary") != candidate_diff or git(checkout, "diff", "--name-only") or git(checkout, "ls-files", "--others", "--exclude-standard"):
                    raise GateError("test execution unexpectedly modified the worktree")
                stage("export")
                summary.update(status="verified", changed_files=changed, diff_stat=git(checkout, "diff", "--cached", "--stat"))
                verified = (candidate_diff + "\n").encode("utf-8")
                if redact_secrets(verified.decode("utf-8"))!=verified.decode("utf-8"):
                    raise GateError("Sensitive material in candidate patch; export refused")
                (output / "verified.patch").write_bytes(verified)
                summary["patch_sha256"] = hashlib.sha256(verified).hexdigest()
            finally:
                git(root, "worktree", "remove", "--force", str(checkout))
    except Exception as exc:
        summary.update(status="blocked", error=str(exc) if isinstance(exc, GateError) else type(exc).__name__)
        (output / "verified.patch").unlink(missing_ok=True)
        raise
    finally:
        (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary
