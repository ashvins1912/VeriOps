'use strict';
// Only synthetic archives in a disposable, network-disabled container.
// Exercise actual installed npm library call sites, not a replacement tar implementation.
const assert = require('node:assert/strict')
const fs = require('node:fs/promises')
const path = require('node:path')
const os = require('node:os')
const { createHash } = require('node:crypto')
const { Readable } = require('node:stream')
const { createRequire } = require('node:module')

async function main () {
  const npm = '/opt/reviewed-npm/lib/node_modules/npm'
  const load = createRequire(path.join(npm, 'package.json'))
  assert.equal(load('tar/package.json').version, '8.0.2')
  assert.equal(load('./package.json').version, '11.21.3')
  const tar = load('tar')
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'veriops-tar-regression-'))
  const checks = {}
  async function check (name, fn) {
    try {
      await fn()
      checks[name] = { passed: true }
    } catch (e) {
      checks[name] = { passed: false, error: String(e.message).replaceAll(root, '[fixture]').slice(0, 300) }
    }
  }
  try {
    const first = path.join(root, 'first')
    const second = path.join(root, 'second')
    for (const [dir, value] of [[first, 'one'], [second, 'two']]) {
      await fs.mkdir(path.join(dir, 'package'), { recursive: true })
      await fs.writeFile(path.join(dir, 'package', 'package.json'), JSON.stringify({name:'veriops-fixture',version:'1.0.0'}))
      await fs.writeFile(path.join(dir, 'package', 'index.js'), value)
      await fs.writeFile(path.join(dir, 'package', 'ignored.txt'), 'ignored')
    }
    const make = async cwd => Buffer.from(await new Response(tar.create({cwd,gzip:true}, ['package'])).arrayBuffer())
    const a = await make(first), b = await make(second)
    await check('package_summary', async () => {
      const { getContents } = load('./lib/utils/tar.js')
      const row = await getContents({name:'veriops-fixture',version:'1.0.0'}, a)
      assert(row.files.some(f => f.path === 'index.js'))
    })
    await check('package_diff_filtered_contents', async () => {
      const readTarballs = load('libnpmdiff/lib/untar.js')
      const result = await readTarballs([{item:a,prefix:'a/'},{item:b,prefix:'b/'}], {diffFiles:['index.js']})
      assert.deepEqual([...result.files], ['index.js'])
      assert.equal(result.refs.get('a/index.js').content,'one')
      assert.equal(result.refs.get('b/index.js').content,'two')
    })
    await check('staged_package_download', async () => {
      const fetchPath = load.resolve('npm-registry-fetch')
      load(fetchPath)
      const originalFetch = require.cache[fetchPath].exports
      const commandPath = load.resolve('./lib/commands/stage/download.js')
      const BaseCommand = load('./lib/base-cmd.js')
      const stageId = '12345678-1234-4234-8234-123456789abc'
      const stageDir = path.join(root,'stage')
      await fs.mkdir(stageDir)
      const previous = process.cwd()
      let calls=0
      require.cache[fetchPath].exports = async (url) => {
        calls++
        assert.equal(url,'/-/stage/'+stageId+'/tarball')
        return {arrayBuffer:async()=>a}
      }
      delete require.cache[commandPath]
      try {
        process.chdir(stageDir)
        const StageDownload=load(commandPath)
        assert(StageDownload.prototype instanceof BaseCommand)
        // Construct only trusted synthetic CLI context. No registry credentials.
        // Private methods require a real class instance.
        const npmContext={flatOptions:{},config:{get:(key)=>key==='json',validate:()=>{}},command:'stage'}
        const command=new StageDownload(npmContext)
        await command.exec([stageId])
        assert.deepEqual(await fs.readFile(path.join(stageDir,'veriops-fixture-1.0.0-'+stageId+'.tgz')),a)
        assert.equal(calls,1)
      } finally {
        process.chdir(previous)
        require.cache[fetchPath].exports=originalFetch
        delete require.cache[commandPath]
      }
    })
    const headers = path.join(root, 'headers')
    await fs.mkdir(path.join(headers, 'node-v22.0.0','include','node'), {recursive:true})
    await fs.writeFile(path.join(headers,'node-v22.0.0','include','node','node.h'),'/* synthetic */')
    await fs.writeFile(path.join(headers,'node-v22.0.0','include','node','config.gypi'),'{}')
    await fs.writeFile(path.join(headers,'node-v22.0.0','include','node','ignored.txt'),'not a header')
    const archive = Buffer.from(await new Response(tar.create({cwd:headers,gzip:true},['node-v22.0.0'])).arrayBuffer())
    const archivePath = path.join(root, 'headers.tgz')
    await fs.writeFile(archivePath,archive)
    const installPath = load.resolve('node-gyp/lib/install.js')
    const downloadPath = load.resolve('node-gyp/lib/download.js')
    load(downloadPath)
    const originalDownload = require.cache[downloadPath].exports
    const version = '22.0.0'
    const gyp = (devDir, opts) => ({
      devDir, opts:{target:version, ...opts}, package:{installVersion:11},
      commands:{remove: async ([v]) => fs.rm(path.join(devDir,v),{recursive:true,force:true})},
    })
    async function verifyFiles (devDir) {
      const dir = path.join(devDir,version,'include','node')
      assert.equal(await fs.readFile(path.join(dir,'node.h'),'utf8'),'/* synthetic */')
      assert.equal(await fs.readFile(path.join(dir,'config.gypi'),'utf8'),'{}')
      await assert.rejects(fs.stat(path.join(dir,'ignored.txt')), {code:'ENOENT'})
    }
    await check('node_gyp_local_tarball_filter', async () => {
      const devDir = path.join(root,'local')
      await load(installPath)(gyp(devDir,{tarball:archivePath}),[version])
      await verifyFiles(devDir)
    })
    // Stub only the transport with in-memory fixtures; actual install, tar
    // extraction, complete download hashing and rollback remain real.
    for (const valid of [true,false]) {
      await check(valid?'node_gyp_download_checksum_valid':'node_gyp_download_checksum_mismatch', async () => {
        const devDir = path.join(root,valid?'valid':'invalid')
        let calls=0
        const hash = valid ? createHash('sha256').update(archive).digest('hex') : '0'.repeat(64)
        require.cache[downloadPath].exports = {...originalDownload,download:async (_gyp,url) => {
          calls++
          const u=new URL(url)
          if(u.hostname!=='synthetic.invalid')throw Error('Unexpected fixture URL')
          if(u.pathname.endsWith('/SHASUMS256.txt'))return {status:200,text:async()=>hash+'  node-v22.0.0-headers.tar.gz\n'}
          if(u.pathname.endsWith('/node-v22.0.0-headers.tar.gz'))return {status:200,body:Readable.from([archive])}
          throw Error('Unexpected fixture download')
        }}
        delete require.cache[installPath]
        try {
          const task=load(installPath)(gyp(devDir,{disturl:'https://synthetic.invalid'}),[version])
          if(valid) {await task;await verifyFiles(devDir)}
          else {await assert.rejects(task,/checksum.*not match/);await assert.rejects(fs.stat(path.join(devDir,version)),{code:'ENOENT'})}
          assert.equal(calls,2)
        } finally {
          require.cache[downloadPath].exports=originalDownload
          delete require.cache[installPath]
        }
      })
    }
  } finally {
    await fs.rm(root,{recursive:true,force:true})
  }
  console.log(JSON.stringify({checks,passed:Object.values(checks).every(x=>x.passed),scope:'Synthetic package summary, diff and node-gyp install; mocked transport only, no registry or real headers.',production_approved:false},null,2))
  if(Object.values(checks).some(x=>!x.passed))process.exitCode=1
}
main().catch(e=>{console.error(e);process.exitCode=1})
