// Opt-in Playwright auto fixture: event counts only, never messages, URLs or bodies.
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
function withVeriOpsDiagnostics(baseTest) {
  return baseTest.extend({
    veriopsDiagnostics: [async ({context}, use) => {
      const counts = {console_errors:0,page_errors:0,failed_requests:0,http_errors:0};
      const attached = new Set();
      const listen = page => {
        if (attached.has(page)) return;
        attached.add(page);
        page.on('console', message => { if (message.type()==='error') counts.console_errors++; });
        page.on('pageerror', () => counts.page_errors++);
        page.on('requestfailed', () => counts.failed_requests++);
        page.on('response', response => { if (response.status()>=400) counts.http_errors++; });
      };
      context.pages().forEach(listen);
      context.on('page',listen);
      try { await use(); }
      finally {
        context.off('page',listen);
        const directory=process.env.VERIOPS_QA_DIAGNOSTICS_DIR;
        if(directory) fs.writeFileSync(path.join(directory,randomUUID()+'.json'),JSON.stringify(counts),{flag:'wx'});
      }
    }, {auto:true}]
  });
}
module.exports={withVeriOpsDiagnostics};
