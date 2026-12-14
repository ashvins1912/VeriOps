'use strict';
// Experimental synthetic-fixture adapter, NOT installed into runtime images.
// Only tar create's byte stream interface is adapted. All extraction APIs,
// archive options, validation, errors and synchronous results remain unchanged.
const { createRequire } = require('node:module');
const { Readable } = require('node:stream');
const path = require('node:path');

const cli = process.argv[1];
if (!cli || path.basename(cli) !== 'npm-cli.js') {
  throw new Error('Reviewed npm fixture CLI required');
}
const resolve = createRequire(path.join(path.dirname(cli), '..', 'package.json'));
const manifest = resolve('tar/package.json');
if (manifest.name !== 'tar' || manifest.version !== '8.0.2') {
  throw new Error('Exact tar candidate required');
}
const modulePath = resolve.resolve('tar');
const original = resolve('tar');
if (typeof original.create !== 'function' || typeof original.c !== 'function') {
  throw new Error('Unexpected tar create API');
}
function adaptCreate(...args) {
  const result = original.create(...args);
  // File-based operations return promises, synchronous operations return
  // their native result, and existing Node streams need no conversion.
  if (!result || typeof result.then === 'function' ||
      typeof result.once === 'function' ||
      typeof result[Symbol.asyncIterator] !== 'function') return result;
  async function* bytes() {
    for await (const chunk of result) {
      if (!(chunk instanceof Uint8Array)) {
        throw new TypeError('Tar create yielded non-byte data');
      }
      yield chunk;
    }
  }
  return Readable.from(bytes(), { objectMode: false });
}
const entry = require.cache[modulePath];
if (!entry || entry.exports !== original) throw new Error('Unexpected tar module identity');
entry.exports = { ...original, create: adaptCreate, c: adaptCreate };
