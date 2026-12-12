'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { pruneReplacedImage } = require('./prune-replaced-image.cjs');
const digest = value => `sha256:${value.repeat(64)}`;
function client(status = 202) {
  const deleted = [];
  return { deleted, listTags: async () => ['latest'],
    getManifest: async () => ({ status: 200, digest: digest('a'), body: { manifests: [{ digest: digest('b') }, { digest: digest('c') }] } }),
    deleteManifest: async value => { deleted.push(value); return status; } };
}
test('current index and children remain protected while replaced objects are deleted', async () => {
  const registry = client();
  await pruneReplacedImage({ client: registry, indexDigest: digest('d'), childDigests: [digest('b'), digest('e')] });
  assert.deepEqual(registry.deleted, [digest('d'), digest('e')]);
});
test('retry after deletion is successful and empty first publication does nothing', async () => {
  const registry = client(404);
  await pruneReplacedImage({ client: registry, indexDigest: digest('d') });
  await pruneReplacedImage({ client: registry, indexDigest: '' });
  assert.deepEqual(registry.deleted, [digest('d')]);
});
test('incomplete live references prevent deletion', async () => {
  const registry = client(); registry.getManifest = async () => ({ status: 503 });
  await assert.rejects(pruneReplacedImage({ client: registry, indexDigest: digest('d') }));
  assert.deepEqual(registry.deleted, []);
});
test('failed deletion remains a failure', async () => {
  await assert.rejects(pruneReplacedImage({ client: client(500), indexDigest: digest('d') }));
});
