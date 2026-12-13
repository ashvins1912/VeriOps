"""Read-only PR review client for CI: queue immutable revision and export actual findings."""
import argparse
import os
from pathlib import Path
import re
import time
from .client import Client

def review(client,project,revision,timeout=300):
    if not re.fullmatch(r"[0-9a-f]{40}",revision):
        raise ValueError("Full commit SHA required.")
    job=client.scan(project,revision,"review:"+project+":"+revision)
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        result=client.run(job["id"])
        if result["status"] in {"scanned","blocked"}:
            return result
        time.sleep(2)
    raise TimeoutError("Review did not finish before deadline.")

def report(result):
    def clean(value):
        return str(value).replace("\r"," ").replace("\n"," ").replace("|","\\|").replace("<","&lt;").replace(">","&gt;").replace(chr(96),"'")
    rows=["# VeriOps pull request review","","Revision: "+clean(result["revision"]),"Status: "+clean(result["status"]),"","Static review leads require validation. A successful scan does not certify security.","","| Rule | Source | Review lead |","|---|---|---|"]
    for f in (result.get("result") or {}).get("findings",[]):
        rows.append("| "+clean(f["rule"])+" | "+clean(f["file"])+":"+clean(f["line"])+" | "+clean(f["summary"])+" |")
    return "\n".join(rows)+"\n"

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project",required=True)
    parser.add_argument("--revision",required=True)
    parser.add_argument("--output",default="VERIOPS_PR_REVIEW.md")
    parser.add_argument("--timeout",type=int,default=300)
    parser.add_argument("--fail-on-review-leads",action="store_true")
    args=parser.parse_args()
    try:
        result=review(Client(),args.project,args.revision,args.timeout)
        output=report(result)
        Path(args.output).write_text(output,encoding="utf-8")
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"],"a",encoding="utf-8") as summary:
                summary.write(output)
        if result["status"]!="scanned":
            return 2
        return 1 if args.fail_on_review_leads and result["result"]["findings"] else 0
    except Exception as exc:
        print("Review unavailable: "+type(exc).__name__)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
