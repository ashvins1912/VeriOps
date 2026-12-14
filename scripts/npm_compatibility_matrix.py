"""Compare pinned public npm distributions with disposable offline packages.

Diagnostic evidence only. No production code, credentials, registry package
installation, or security clearance. Old tar is used solely as a synthetic
control; never promote it as a security fix.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NPM12 = {"name": "npm", "version": "12.2.3",
         "tarball": "https://registry.npmjs.org/npm/-/npm-12.2.3.tgz",
         "integrity": "sha512-ovmNRRe76Jvcp1E6iOePQ6H9Zr4XMOrqgfaeGNhtRvP3XSl2Lo/a9C1N5/jRlLLrsqCem/omgGdZHpZ5a6yn1Q=="}
NPM12_SHA256 = "fa0711dd513fa1386bbad3962a292cb813461cb57dedf07d6eb7efe76dffe897"


def checked_download(script, lock, output):
    subprocess.run(["node", str(ROOT / "scripts" / script), str(lock), str(output)],
                   check=True, timeout=150)


def unpack(archive, destination):
    destination.mkdir()
    with tarfile.open(archive, "r:gz") as t:
        members = []
        total = 0
        for member in t:
            total += member.size
            if (len(members) >= 30000 or total > 128 * 2**20
                    or not (member.isfile() or member.isdir())
                    or not member.name.startswith("package/")
                    or ".." in Path(member.name).parts):
                raise ValueError("Unexpected archive member")
            members.append(member)
        t.extractall(destination, members=members, filter="data")
    return destination / "package"


def run_step(cli, cwd, env, args, *, bridge=False):
    # A reviewed synthetic fixture only; suppress raw command output and paths.
    bridge_script = "npm_tar8_minipass_fixture.cjs" if bridge == "minipass" else "npm_tar8_fixture_bridge.cjs"
    preload = ["--require", str(ROOT / "scripts" / bridge_script)] if bridge else []
    completed = subprocess.run(["node", *preload, str(cli), *args], cwd=cwd, env=env,
                               capture_output=True, timeout=60)
    log = Path(env["npm_config_cache"]) / "_logs"
    records = [completed.stdout[:65536], completed.stderr[:65536]]
    if log.is_dir():
        for file in sorted(log.glob("*-debug-0.log"))[-2:]:
            if file.is_file() and file.stat().st_size <= 1048576:
                records.append(file.read_bytes())
    raw = b"\n".join(records).decode("utf-8", errors="replace")
    # Only allowlisted machine error categories; no arbitrary log lines.
    codes = sorted(set(re.findall(r"\b(?:ERR_PACKAGE_PATH_NOT_EXPORTED|ERR_REQUIRE_ESM|MODULE_NOT_FOUND|ENOTCACHED|EINTEGRITY|EBADENGINE|EUSAGE|ENOENT|EACCES|TypeError|ReferenceError|SyntaxError|RangeError)\b", raw)))
    if "double-loading config" in raw.lower():
        codes.append("DUPLICATE_CONFIG_PATH")
    # Only retain identifier-shaped error details from the synthetic fixture.
    # No raw exception messages, paths, command arguments, URLs or credentials.
    symbols = set()
    for match in re.finditer(r"TypeError:\s*([A-Za-z_$][A-Za-z0-9_$.]{0,95}) is not a function\b", raw):
        symbols.add(match.group(1))
    for match in re.finditer(r"Cannot read properties of (?:undefined|null) \(reading '([A-Za-z_$][A-Za-z0-9_$]{0,95})'\)", raw):
        symbols.add(match.group(1))
    # The fixture environment contains no real data or credentials. Retain
    # only known package-relative frame coordinates, never arbitrary messages.
    frames = []
    for match in re.finditer(r"(?:^|[\s(])(?:[A-Za-z0-9_./-]+/)?npm/(node_modules/(?:pacote|tar|@npmcli/[A-Za-z0-9_-]+|minipass|libnpmpack)/[A-Za-z0-9_./-]+\.js|lib/[A-Za-z0-9_./-]+\.js):([0-9]{1,6}):([0-9]{1,5})", raw):
        frame = {"file":match.group(1),"line":int(match.group(2)),"column":int(match.group(3))}
        if frame not in frames and len(frames)<20:
            frames.append(frame)
    messages = []
    for line in raw.splitlines():
        # Only fixed exception classifications, not the entire log.
        for needle in ("not a function","not iterable","not async iterable","Invalid tar","Invalid stream","Cannot read properties","Unexpected end","write after end","premature close","ERR_INVALID_ARG_TYPE","ERR_STREAM_PREMATURE_CLOSE","ERR_STREAM_WRITE_AFTER_END","ERR_INVALID_STATE","ERR_INVALID_RETURN_VALUE","EPIPE"):
            if needle.lower() in line.lower() and needle not in messages:
                messages.append(needle)
    return {"exit_code": completed.returncode, "diagnostic_codes": codes,
            "missing_api_symbols": sorted(symbols)[:20], "package_frames":frames,
            "error_categories":messages}


def compare(root, npm, tar, label, patched, *, bridge=False):
    case = root / label
    case.mkdir()
    home = case / "home"
    home.mkdir()
    dist = case / "npm"
    shutil.copytree(npm, dist)
    if patched:
        bundled = dist / "node_modules" / "tar"
        if not bundled.is_dir() or bundled.is_symlink():
            raise ValueError("Bundled tar not found")
        shutil.rmtree(bundled)
        shutil.copytree(tar, bundled)
    migration = None
    if bridge == "callsite":
        from npm_tar8_callsite_migration import migrate
        migration = migrate(dist)
        bridge = False
    installed = json.loads((dist / "node_modules/tar/package.json").read_text())
    pkg = case / "package"
    pkg.mkdir()
    (pkg / "package.json").write_text(json.dumps({"name":"veriops-offline-fixture","version":"1.0.0","main":"index.js"}))
    (pkg / "index.js").write_text("module.exports = 42;\n")
    app = case / "app"
    app.mkdir()
    (app / "package.json").write_text(json.dumps({"name":"fixture-app","version":"1.0.0","private":True}))
    # npm requires separately loaded user and global config paths.
    userconfig, globalconfig = home / "user.npmrc", home / "global.npmrc"
    userconfig.touch(); globalconfig.touch()
    env = {"PATH":os.environ["PATH"],"HOME":str(home),"LANG":"C.UTF-8",
           "npm_config_cache":str(case / "cache"),"npm_config_userconfig":str(userconfig),
           "npm_config_globalconfig":str(globalconfig),"npm_config_offline":"true",
           "npm_config_ignore_scripts":"true","npm_config_audit":"false",
           "npm_config_fund":"false","npm_config_update_notifier":"false",
           "npm_config_loglevel":"verbose"}
    # Inspect only public export names and class prototype methods.
    shape = subprocess.run(["node", "-e",
        "const r=require('node:module').createRequire(process.argv[1]);const t=r('tar');"
        "const shape={exports:Object.keys(t).sort(),prototypes:{}};"
        "for(const k of ['Pack','Unpack','ReadEntry','WriteEntry','Parse','Header','Pax'])"
        "if(typeof t[k]==='function')shape.prototypes[k]=Object.getOwnPropertyNames(t[k].prototype||{}).sort();"
        "console.log(JSON.stringify(shape))", str(dist/"package.json")],
        cwd=app, env=env, capture_output=True, timeout=20)
    api = json.loads(shape.stdout) if shape.returncode == 0 and len(shape.stdout)<=16384 else {}
    # Inspect tar.c's actual returned object using the disposable package.
    stream_shape = subprocess.run(["node","-e",
        "const r=require('node:module').createRequire(process.argv[1]);const t=r('tar');"
        "const o=t.c({cwd:process.argv[2],gzip:true},['index.js']);"
        "console.log(JSON.stringify({constructor:o?.constructor?.name,methods:Object.fromEntries(['then','once','on','pipe','concat','getReader','read','destroy','write','end'].map(k=>[k,typeof o?.[k]])),asyncIterator:typeof o?.[Symbol.asyncIterator],iterator:typeof o?.[Symbol.iterator]}));"
        "if(o?.destroy)o.destroy();else if(o?.cancel)Promise.resolve(o.cancel()).catch(()=>{});",str(dist/"package.json"),str(pkg)],
        cwd=app,env=env,capture_output=True,timeout=20)
    stream_api = {}
    if stream_shape.returncode==0 and len(stream_shape.stdout)<=4096:
        stream_api=json.loads(stream_shape.stdout)

    cli = dist / "bin/npm-cli.js"
    flags = ["--offline","--ignore-scripts","--no-audit","--no-fund"]
    steps = {"version": run_step(cli, app, env, ["--version"], bridge=bridge)}
    steps["pack"] = run_step(cli, pkg, env, ["pack", *flags, "--pack-destination", str(app)], bridge=bridge)
    if steps["pack"]["exit_code"] == 0:
        steps["install"] = run_step(cli, app, env, ["install", *flags, "./veriops-offline-fixture-1.0.0.tgz"], bridge=bridge)
        if steps["install"]["exit_code"] == 0:
            steps["ci"] = run_step(cli, app, env, ["ci", *flags], bridge=bridge)
            if steps["ci"]["exit_code"] == 0:
                proc = subprocess.run(["node","-e","if(require('veriops-offline-fixture')!==42)process.exit(1)"],
                                      cwd=app, env=env, capture_output=True, timeout=20)
                steps["module_smoke"] = {"exit_code":proc.returncode}
    # Inspect public, hash-pinned dependency call sites, not project or user logs.
    imports = set()
    call_sites = []
    for path in dist.rglob("*.js"):
        if path.stat().st_size <= 2**20 and not path.is_symlink():
            source = path.read_text(errors="replace")
            hits = re.findall(r"""require\(\s*['"](tar(?:/[A-Za-z0-9_./-]+)?)['"]\s*\)""", source)
            imports.update(hits)
            if hits and len(call_sites)<64:
                for number,line in enumerate(source.splitlines(),1):
                    if re.search(r"\btar\.(?:c|create|x|extract|t|list|Pack|Unpack)\b",line) and len(call_sites)<64:
                        call_sites.append({"file":str(path.relative_to(dist)),"line":number,"source":line.strip()[:220]})
        if len(imports) > 128:
            raise ValueError("Import budget")
    return {"npm_version":json.loads((dist/"package.json").read_text())["version"],
            "tar_version":installed["version"],"experimental_stream_bridge":bridge,"callsite_migration":migration,"literal_tar_imports":sorted(imports), "public_dependency_call_sites":call_sites, "public_api_shape":api, "tar_create_return_shape":stream_api,
            "steps":steps,"synthetic_passed":len(steps)==5 and all(x["exit_code"]==0 for x in steps.values())}


def main():
    with tempfile.TemporaryDirectory(prefix="veriops-npm-qa-") as folder:
        root = Path(folder)
        npm11 = root / "npm11.tgz"
        npm12 = root / "npm12.tgz"
        tar = root / "tar.tgz"
        lock12 = root / "npm12.json"
        lock12.write_text(json.dumps(NPM12))
        checked_download("fetch_npm_distribution.mjs", ROOT/"constraints/npm-cli.json", npm11)
        checked_download("fetch_npm_distribution.mjs", lock12, npm12)
        if hashlib.sha256(npm12.read_bytes()).hexdigest() != NPM12_SHA256:
            raise ValueError("npm12 archive digest mismatch")
        checked_download("fetch_tar_candidate.mjs", ROOT/"constraints/npm-tar-candidate.json", tar)
        n11, n12, t8 = (unpack(a, root/n) for a,n in ((npm11,"v11"),(npm12,"v12"),(tar,"tar8")))
        result = {"revision":os.environ.get("GITHUB_SHA"),"scope":"Synthetic offline package fixture only; no full frontend compatibility, scan clearance or production approval.",
                  "cases":{},"production_approved":False}
        for name, npm, patched, bridge in (("npm11_control",n11,False,False),("npm11_tar8",n11,True,False),("npm12_tar8",n12,True,False),("npm11_tar8_bridge",n11,True,True),("npm12_tar8_bridge",n12,True,True),("npm11_tar8_minipass",n11,True,"minipass"),("npm12_tar8_minipass",n12,True,"minipass"),("npm11_tar8_callsite",n11,True,"callsite")):
            try:
                result["cases"][name] = compare(root,npm,t8,name,patched,bridge=bridge)
            except (ValueError,OSError,subprocess.SubprocessError) as exc:
                result["cases"][name] = {"error_type":type(exc).__name__,"synthetic_passed":False}
        print(json.dumps(result,sort_keys=True,indent=2))
        return 0 if result["cases"]["npm11_control"]["synthetic_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
