"""Bounded in-process cache of file-local policy results, never raw source."""
from collections import OrderedDict
import hashlib
import json

VERSION="policy-file-v1"

def rules_digest(rules):
    return hashlib.sha256(json.dumps(rules,sort_keys=True,separators=(",",":")).encode()).hexdigest()

class PolicyCache:
    def __init__(self,max_entries=4096,max_bytes=16*1024*1024):
        if max_entries<1 or max_bytes<1:raise ValueError("Invalid cache budget.")
        self.entries=OrderedDict()
        self.max_entries=max_entries
        self.max_bytes=max_bytes
        self.bytes=0
    def evaluate(self,scope,sources,rules):
        # Registry lock serializes this instance. Never share across tenants.
        from .policy_engine import evaluate
        policy=rules_digest(rules)
        hits=[];reused=0;analyzed=0
        for path,source in sources:
            key=(scope,VERSION,policy,path,hashlib.sha256(source.encode("utf-8")).hexdigest())
            if key in self.entries:
                data=self.entries[key];self.entries.move_to_end(key);reused+=1
            else:
                data=json.dumps(evaluate([(path,source)],rules),separators=(",",":")).encode()
                analyzed+=1
                if len(data)<=min(self.max_bytes,65536):
                    while self.entries and (len(self.entries)>=self.max_entries or self.bytes+len(data)>self.max_bytes):
                        _,old=self.entries.popitem(last=False);self.bytes-=len(old)
                    self.entries[key]=data;self.bytes+=len(data)
            hits.extend(json.loads(data))
        return sorted(hits,key=lambda h:(h["file"],h["line"],h["rule_id"])),{"policy_files_reused":reused,"policy_files_evaluated":analyzed,"policy_digest":policy}
