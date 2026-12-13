'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { pruneReplacedImage, snapshotRepository, pruneManifestDigests, createRegistryClient, carryForwardDigests, findPreviousSnapshotRunId } = require('./prune-replaced-image.cjs');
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
test('repository snapshot captures every tagged index and child digest', async () => {
  const registry = client();
  registry.listTags = async () => ['latest', '1.8.0', '1.8.0-amd64'];
  const snapshot = await snapshotRepository({ client: registry });
  assert.deepEqual(snapshot.tags, ['latest', '1.8.0', '1.8.0-amd64']);
  assert.deepEqual(new Set(snapshot.digests), new Set([digest('a'), digest('b'), digest('c')]));
});
test('a missing Docker Hub repository is an empty snapshot', async () => {
  const registry = createRegistryClient({ imageName: 'owner/wirebuddy', token: 'token', fetchImpl: async () => ({ status: 404, ok: false }) });
  assert.deepEqual(await registry.listTags(), []);
});
test('purging a repository snapshot preserves all digests still reachable from remaining tags', async () => {
  const registry = client();
  const result = await pruneManifestDigests({ client: registry, digests: [digest('a'), digest('b'), digest('d')] });
  assert.deepEqual(result.kept, [digest('a'), digest('b')]);
  assert.deepEqual(registry.deleted, [digest('d')]);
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
test('malformed successful manifest responses fail closed before any deletion', async () => {
  const missingDigest = client();
  missingDigest.getManifest = async () => ({ status: 200, digest: '', body: { manifests: [] } });
  await assert.rejects(pruneReplacedImage({ client: missingDigest, indexDigest: digest('d') }), /no valid manifest digest/);
  assert.deepEqual(missingDigest.deleted, []);

  const malformedChild = client();
  malformedChild.getManifest = async () => ({ status: 200, digest: digest('a'), body: { manifests: [{}] } });
  await assert.rejects(pruneReplacedImage({ client: malformedChild, indexDigest: digest('d') }), /invalid child digest/);
  assert.deepEqual(malformedChild.deleted, []);

  const malformedList = client();
  malformedList.getManifest = async () => ({ status: 200, digest: digest('a'), body: { manifests: 'not-an-array' } });
  await assert.rejects(pruneReplacedImage({ client: malformedList, indexDigest: digest('d') }), /invalid child manifest list/);
  assert.deepEqual(malformedList.deleted, []);
});
test('failed deletion remains a failure', async () => {
  await assert.rejects(pruneReplacedImage({ client: client(500), indexDigest: digest('d') }));
});
test('an override finishes the cleanup of an interrupted run without deleting a live digest', async () => {
  const registry = client();
  const snapshot = await snapshotRepository({ client: registry });
  const merged = carryForwardDigests(snapshot, { digests: [digest('d'), digest('a')] });
  assert.deepEqual(new Set(merged.digests), new Set([digest('a'), digest('b'), digest('c'), digest('d')]));
  const result = await pruneManifestDigests({ client: registry, digests: merged.digests });
  assert.deepEqual(registry.deleted, [digest('d')]);
  assert.deepEqual(new Set(result.kept), new Set([digest('a'), digest('b'), digest('c')]));
});
test('carrying digests forward is repeatable and rejects a malformed earlier snapshot', () => {
  const snapshot = { tags: ['latest'], digests: [digest('a')] };
  const once = carryForwardDigests(snapshot, { digests: [digest('d')] });
  assert.deepEqual(carryForwardDigests(once, { digests: [digest('d')] }).digests, once.digests);
  assert.throws(() => carryForwardDigests(snapshot, {}), /no digest list/);
  assert.throws(() => carryForwardDigests(snapshot, { digests: ['sha256:short'] }), /invalid digest/);
});
test('the newest unexpired snapshot artifact names the run to carry forward', async () => {
  const artifacts = [
    { expired: false, created_at: '2026-01-01T00:00:00Z', workflow_run: { id: 1 } },
    { expired: false, created_at: '2026-01-03T00:00:00Z', workflow_run: { id: 3 } },
    { expired: true, created_at: '2026-01-05T00:00:00Z', workflow_run: { id: 5 } },
  ];
  const github = { rest: { actions: { listArtifactsForRepo: async () => ({ data: { artifacts } }) } } };
  assert.equal(await findPreviousSnapshotRunId({ github, owner: 'o', repo: 'r', name: 'n' }), 3);
  github.rest.actions.listArtifactsForRepo = async () => ({ data: { artifacts: [] } });
  assert.equal(await findPreviousSnapshotRunId({ github, owner: 'o', repo: 'r', name: 'n' }), null);
});
