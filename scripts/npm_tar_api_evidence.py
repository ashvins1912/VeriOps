"""Inspect exact pinned public npm/tar source interfaces, without executing them."""
import hashlib
import json
from pathlib import Path
import tempfile
from npm_compatibility_matrix import ROOT, checked_download, unpack

def main():
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        npm=root/"npm.tgz"
        tar=root/"tar.tgz"
        checked_download("fetch_npm_distribution.mjs",ROOT/"constraints/npm-cli.json",npm)
        checked_download("fetch_tar_candidate.mjs",ROOT/"constraints/npm-tar-candidate.json",tar)
        n=unpack(npm,root/"npm")
        t=unpack(tar,root/"tar")
        output=Path("tar-api-evidence")
        output.mkdir(exist_ok=True)
        files={}
        selected=["node_modules/pacote/lib/dir.js","node_modules/pacote/lib/fetcher.js",
                  "lib/utils/tar.js","lib/commands/stage/download.js",
                  "node_modules/libnpmdiff/lib/untar.js","node_modules/libnpmdiff/lib/tarball.js",
                  "node_modules/node-gyp/lib/install.js"]
        for name in selected:
            path=n/name
            if path.is_file():
                data=path.read_bytes()
                if len(data)>65536:raise ValueError("Source budget")
                files["npm/"+name]=data.decode("utf-8")
        for path in sorted(t.rglob("*.d.ts")):
            name=path.relative_to(t).as_posix()
            if name.startswith("dist/commonjs/") and any(key in name.lower() for key in ("index.d.ts","extract","list","create","options","read-entry","parser","unpack","entry-cursor")):
                data=path.read_bytes()
                if len(data)>65536:raise ValueError("Declaration budget")
                files["tar/"+name]=data.decode("utf-8")
        for name in ("README.md","package.json"):
            p=t/name
            if p.is_file() and p.stat().st_size<=100000:
                files["tar/"+name]=p.read_text()
        if not any(k.startswith("tar/dist/") for k in files):raise ValueError("No declarations found")
        if sum(len(v) for v in files.values())>600000:raise ValueError("Aggregate source budget")
        (output/"interfaces.json").write_text(json.dumps({"npm_sha256":hashlib.sha256(npm.read_bytes()).hexdigest(),
            "tar_sha256":hashlib.sha256(tar.read_bytes()).hexdigest(),"files":files},indent=2))
if __name__=="__main__":main()
