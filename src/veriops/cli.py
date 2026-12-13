import argparse
import json
from pathlib import Path
from .discovery import write_map
from .pipeline import heal

def main():
    parser = argparse.ArgumentParser(prog="veriops")
    commands = parser.add_subparsers(dest="command", required=True)
    audit = commands.add_parser("discover", help="inventory Python services and static review leads")
    audit.add_argument("--root", default=".")
    audit.add_argument("--output", default="docs/system-map.json")
    run = commands.add_parser("heal", help="verify a trusted patch recipe in a temporary Git worktree")
    run.add_argument("--root", default=".")
    run.add_argument("--recipe", required=True)
    run.add_argument("--output", default=".veriops/run")
    args = parser.parse_args()
    try:
        if args.command == "discover":
            result = write_map(args.root, args.output)
            print(json.dumps({k: len(v) for k, v in result.items() if isinstance(v, list)}, indent=2))
            return 1 if result["parse_errors"] else 0
        result = heal(args.root, args.recipe, args.output)
        print(json.dumps(result, indent=2))
        return 0
    except Exception as exc:
        print(f"VeriOps blocked: {type(exc).__name__}. See evidence directory for gate result.")
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
