"""Experimental migration of exact npm 11.21.3 call sites to tar 8.0.2.

Only invoked on a disposable verified distribution. No runtime promotion.
No archive security checks or package filters are removed.
"""
import hashlib
import json
from pathlib import Path

PINS = {
    "node_modules/pacote/lib/dir.js":"185f5bc3ec548b1a6adfe963e4ed2275159e3654b6ca0d136a45671bf642c0df",
    "node_modules/pacote/lib/fetcher.js":"97dbf9a402ad3329c517aa35928da4c115a2e3a77b51f513729a8e253ee1144a",
    "lib/utils/tar.js":"6d53ea7bf72553d9b96ab41eb2cbe7f2012ad786798f9f850dde9a1618e74fff",
    "lib/commands/stage/download.js":"2db24308b3221cb1a0260c654961727c648c4490d8910c0c10c1f4c24e0546c5",
    "node_modules/libnpmdiff/lib/untar.js":"945beeab5e36f3f0097570fb52767e51b1dd0fb5b214c32ac3028f71ea37a9f2",
    "node_modules/libnpmdiff/lib/tarball.js":"ff15dbdd5bacdeff5500c6ef220808958e59a04af45e39d584c21743a53b9ea0",
    "node_modules/node-gyp/lib/install.js":"f0a0017fec48692a8eb8922b6eaff8d12f4a4eb1af4e42f23efa3e8797dff2c3",
}

def replace(source, old, new):
    if source.count(old)!=1:
        raise ValueError("Exact reviewed call site mismatch")
    return source.replace(old,new)

def migrate(root):
    root=Path(root)
    if json.loads((root/"package.json").read_text())["version"]!="11.21.3":
        raise ValueError("Unexpected npm version")
    if json.loads((root/"node_modules/tar/package.json").read_text())["version"]!="8.0.2":
        raise ValueError("Unexpected tar version")
    sources={}
    for name,expected in PINS.items():
        p=root/name
        raw=p.read_bytes()
        if p.is_symlink() or hashlib.sha256(raw).hexdigest()!=expected:
            raise ValueError("Unreviewed source identity: "+name)
        sources[name]=raw.decode("utf-8")
    name="node_modules/pacote/lib/dir.js"
    s=sources[name]
    s=replace(s,"const tar = require('tar')","const tar = require('tar')\nconst { Readable } = require('node:stream')")
    s=replace(s,".then(files => tar.c(tarCreateOptions(this.package), files)\n        .on('error', er => stream.emit('error', er)).pipe(stream))",
        ".then(files => Readable.fromWeb(tar.create(tarCreateOptions(this.package), files), { objectMode: false })\n        .on('error', er => stream.emit('error', er)).pipe(stream))")
    sources[name]=s
    name="node_modules/pacote/lib/fetcher.js"
    s=sources[name]
    begin=s.index("  #extract (dest, tarball) {")
    end=s.index("\n  }",begin)+len("\n  }")
    old=s[begin:end]
    if "tarball.pipe(extractor)" not in old:raise ValueError("Unexpected extractor")
    s=replace(s,old,"""  async #extract (dest, tarball) {
    try {
      await tar.extract({
        ...this.#tarxOptions({ cwd: dest }),
        preservePaths: false,
        chmod: false,
        input: tarball,
      })
    } catch (er) {
      log.warn('tar', er.message)
      log.silly('tar', er)
      throw er
    }
    return {
      resolved: this.resolved,
      integrity: this.integrity && String(this.integrity),
      from: this.from,
    }
  }""")
    sources[name]=replace(s,"      noChmod: true,","      chmod: false,")
    name="lib/utils/tar.js"
    s=replace(sources[name],"  const stream = tar.t({\n    onentry (entry) {","  await tar.list({\n    input: tarball,\n    onEntry (entry) {")
    sources[name]=replace(s,"  stream.end(tarball)\n","")
    name="lib/commands/stage/download.js"
    s=sources[name]
    begin=s.index("    const stream = tar.t({")
    end=s.index("    if (!manifestJson)",begin)
    sources[name]=replace(s,s[begin:end],"""    await tar.list({
      input: tarballData,
      async onEntry (entry) {
        if (entry.path === 'package/package.json') {
          manifestJson = JSON.parse(await entry.text())
        }
      },
    })
""")
    name="node_modules/libnpmdiff/lib/tarball.js"
    s=sources[name]
    sources[name]=replace(s,"tar.c(tarCreateOptions(manifest), files).concat()",
        "new Response(tar.create(tarCreateOptions(manifest), files)).arrayBuffer().then(data => Buffer.from(data))")
    name="node_modules/libnpmdiff/lib/untar.js"
    s=replace(sources[name],"const untar = ({ files, refs }, { filterFiles, item, prefix }) => {",
        "const untar = async ({ files, refs }, { filterFiles, item, prefix }) => {")
    s=replace(s,"  tar.list({\n    filter: (path, entry) => {",
        "  await tar.list({\n    input: item,\n    async onEntry (entry) {\n      const path = entry.path")
    s=replace(s,"content = entry.concat()","content = Buffer.from(await entry.bytes())")
    s=replace(s,"  })\n    .on('error', /* istanbul ignore next */ e => {\n      throw e\n    })\n    .end(item)","  })")
    sources[name]=replace(s,"    untar({","    await untar({")
    # Node-gyp must consume the complete original download to compute its
    # checksum. Use a private spool separate from the extraction directory;
    # retain the original checksum transform, error handling and filter.
    name="node_modules/node-gyp/lib/install.js"
    s=sources[name]
    begin=s.index("            await pipeline(")
    end=s.index("\n          } catch (err)",begin)
    old=s[begin:end]
    if "new ShaSum" not in old or "tar.extract({" not in old:
        raise ValueError("Unexpected node-gyp download call site")
    sources[name]=replace(s,old,"""            const downloadDir = await fs.mkdtemp(path.join(os.tmpdir(), 'node-gyp-download-'))
            try {
              const archive = path.join(downloadDir, 'headers.tar')
              await pipeline(
                res.body,
                new ShaSum((_, checksum) => {
                  const filename = path.basename(release.tarballUrl).trim()
                  contentShasums[filename] = checksum
                  log.verbose('content checksum', filename, checksum)
                }),
                createWriteStream(archive, { flags: 'wx', mode: 0o600 })
              )
              await tar.extract({
                file: archive,
                strip: 1,
                cwd: tarExtractDir,
                filter: isValid,
                onwarn,
                preservePaths: false,
              })
            } finally {
              await fs.rm(downloadDir, { recursive: true, force: true })
            }""")
    for name,source in sources.items():
        (root/name).write_text(source,encoding="utf-8")
    return {"migrated":list(sources),
            "unresolved":["node-gyp download regression, full frontend build, other unreviewed npm call sites"],
            "production_approved":False}
