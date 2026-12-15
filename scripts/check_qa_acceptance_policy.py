"""Validate minimum QA holdout policy thresholds before independent evaluation."""
import argparse,json
from veriops.qa_acceptance_policy import verify_policy_files
p=argparse.ArgumentParser(description=__doc__)
p.add_argument("--detector",required=True);p.add_argument("--candidate",required=True)
a=p.parse_args()
try:
    result=verify_policy_files(a.detector,a.candidate)
except (ValueError,OSError,TypeError):
    p.exit(1,"QA acceptance policy blocked: missing or insufficient strict thresholds.\n")
print(json.dumps(result,indent=2))
