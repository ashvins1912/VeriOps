"""Build and start the local VeriOps dashboard with one command."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import venv

ROOT = Path(__file__).resolve().parents[1]


def run(*args, cwd=ROOT):
    subprocess.run([str(arg) for arg in args], cwd=cwd, check=True)


def check_history(root):
    recipe = json.loads((root / "recipes/demo.json").read_text(encoding="utf-8"))
    if not shutil.which("git"):
        raise RuntimeError("Git is required. Install Git and retry.")
    result = subprocess.run(["git", "-C", str(root), "cat-file", "-e", recipe["baseline_ref"] + "^{commit}"], capture_output=True)
    if result.returncode:
        raise RuntimeError("Replay commit is missing. Use a full Git clone (or git fetch --unshallow for shallow clones).")


def prepare(root):
    npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
    node = shutil.which("node")
    if not node or not npm:
        raise RuntimeError("Install Node.js 22.12+ with npm, then retry.")
    version = subprocess.check_output([node, "--version"], text=True).strip().lstrip("v")
    major, minor, *_ = map(int, version.split("."))
    if (major, minor) < (22, 12):
        raise RuntimeError("Node.js 22.12+ is required by this launcher.")
    env = root / ".venv"
    python = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not python.is_file():
        venv.EnvBuilder(with_pip=True).create(env)
    run(python, "-m", "pip", "install", "-e", ".[test]", cwd=root)
    frontend = root / "frontend"
    run(npm, "ci" if (frontend / "package-lock.json").exists() else "install", "--no-audit", "--no-fund", cwd=frontend)
    run(npm, "run", "build", cwd=frontend)
    return python


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--reuse", action="store_true", help="Use the current Python environment and existing frontend build.")
    parser.add_argument("--prepare-only", action="store_true", help="Install and build, but do not start the server.")
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("Port must be between 0 and 65535.")
    if args.reuse and args.prepare_only:
        parser.error("--reuse and --prepare-only cannot be combined.")
    try:
        if sys.version_info < (3, 11):
            raise RuntimeError("Python 3.11+ is required.")
        check_history(ROOT)
        python = sys.executable if args.reuse else prepare(ROOT)
        if not (ROOT / "frontend/dist/index.html").is_file():
            raise RuntimeError("Frontend build missing. Run scripts/start.py without --reuse.")
        if args.prepare_only:
            print("VeriOps is ready.", flush=True)
            return 0
        run(python, "-m", "veriops.server", "--root", ROOT, "--port", args.port)
        return 0
    except KeyboardInterrupt:
        return 130
    except (RuntimeError, OSError, subprocess.CalledProcessError, ValueError) as exc:
        print(f"VeriOps startup failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
