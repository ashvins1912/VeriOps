import argparse
import json
from pathlib import Path
from .discovery import write_map
from .pipeline import heal
from .projects import inventory
from .policy_engine import load_packs

def main():
    parser = argparse.ArgumentParser(prog="veriops")
    commands = parser.add_subparsers(dest="command", required=True)
    audit = commands.add_parser("discover", help="inventory Python services and static review leads")
    audit.add_argument("--root", default=".")
    audit.add_argument("--policy-pack",default=None,help="Comma-separated installed policy packs")
    audit.add_argument("--policy-directory",help="Explicit locally trusted directory for custom declarative policy packs")
    audit.add_argument("--output", default="docs/system-map.json")
    run = commands.add_parser("heal", help="verify a trusted patch recipe in a temporary Git worktree")
    run.add_argument("--root", default=".")
    run.add_argument("--recipe", required=True)
    run.add_argument("--output", default=".veriops/run")
    guard=commands.add_parser("init-guardrails",help="Print or explicitly write agent guardrail instructions")
    guard.add_argument("--root",default=".")
    guard.add_argument("--write",action="store_true",help="Create AGENTS.md and .cursorrules only if absent")
    args = parser.parse_args()
    try:
        if args.command == "init-guardrails":
            from .guardrails import agent_instructions
            print(agent_instructions(args.root,args.write))
            return 0
        if args.command == "discover":
            result = inventory(Path(args.root),policy_rules=load_packs(args.policy_pack,args.policy_directory))
            output=Path(args.output)
            output.parent.mkdir(parents=True,exist_ok=True)
            output.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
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
