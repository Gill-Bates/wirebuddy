'use strict';

const SCRIPT_NAME = 'prune-replaced-image.cjs';
const SCRIPT_DESCRIPTION = 'Snapshot tagged Docker Hub manifests and delete old objects after references are removed.';
const SCRIPT_SOURCE = '.github/scripts/prune-replaced-image.cjs';
const SCRIPT_AUTHOR = 'Gill-Bates';
const SCRIPT_HELP = `https://github.com/Gill-Bates/wirebuddy/blob/main/${SCRIPT_SOURCE}`;

const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const ACCEPT = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.v2+json'
].join(', ');

function manifestChildren(manifest, tag) {
  if (!manifest.body || typeof manifest.body !== 'object' || Array.isArray(manifest.body)) {
    throw new Error(`Tag ${tag} returned an invalid manifest body`);
  }
  const children = manifest.body.manifests;
  if (children === undefined) return [];
  if (!Array.isArray(children)) throw new Error(`Tag ${tag} returned an invalid child manifest list`);
  return children.map((child) => {
    if (!child || typeof child !== 'object' || !DIGEST_RE.test(child.digest || '')) {
      throw new Error(`Tag ${tag} has an invalid child digest`);
    }
    return child.digest;
  });
}

/**
 * @param {object} input `{client, indexDigest, childDigests, log}`; `client` has `listTags()`,
 *   `getManifest(reference)` -> `{status, digest, body}` and `deleteManifest(digest)` -> HTTP status.
 * @returns {Promise<{deleted: string[], kept: string[]}>}
 * @throws {Error} on any status other than deleted or already gone
 */
async function pruneReplacedImage({ client, indexDigest, childDigests = [], log = () => {} }) {
  if (!indexDigest) {
    log('No replaced image to delete.');
    return { deleted: [], kept: [] };
  }
  return pruneManifestDigests({ client, digests: [indexDigest, ...childDigests], log });
}

async function pruneManifestDigests({ client, digests, log = () => {} }) {
  const candidates = [...new Set(digests)];
  const invalid = candidates.filter((digest) => !DIGEST_RE.test(digest));
  if (invalid.length > 0) throw new Error(`Invalid digest(s) to delete: ${invalid.join(', ')}`);

  // Every tag counts, including latest and the arch-specific tags: a referenced digest must survive.
  const referenced = new Set();
  for (const tag of await client.listTags()) {
    const manifest = await client.getManifest(tag);
    if (manifest.status === 404) continue;
    if (manifest.status !== 200) throw new Error(`Could not read tag ${tag}: HTTP ${manifest.status}`);
    if (!DIGEST_RE.test(manifest.digest || '')) throw new Error(`Tag ${tag} has no valid manifest digest`);
    referenced.add(manifest.digest);
    for (const child of manifestChildren(manifest, tag)) referenced.add(child);
  }

  const deleted = [];
  const kept = [];
  for (const digest of candidates) {
    if (referenced.has(digest)) {
      log(`Keeping ${digest}: still referenced by a tag`);
      kept.push(digest);
      continue;
    }
    const status = await client.deleteManifest(digest);
    if (status === 404) {
      log(`Already gone: ${digest}`);
    } else if (status === 202) {
      log(`Deleted ${digest}`);
    } else {
      throw new Error(`Deleting ${digest} failed with HTTP ${status}; the step is safe to re-run.`);
    }
    deleted.push(digest);
  }
  return { deleted, kept };
}

async function snapshotRepository({ client }) {
  const tags = await client.listTags();
  const digests = new Set();
  for (const tag of tags) {
    const manifest = await client.getManifest(tag);
    if (manifest.status === 404) continue;
    if (manifest.status !== 200) throw new Error(`Could not read tag ${tag}: HTTP ${manifest.status}`);
    if (!DIGEST_RE.test(manifest.digest || '')) throw new Error(`Tag ${tag} has no valid manifest digest`);
    digests.add(manifest.digest);
    for (const child of manifestChildren(manifest, tag)) digests.add(child);
  }
  return { tags, digests: [...digests] };
}

/**
 * Adds the digests of an earlier run's snapshot to this run's snapshot, so a later override can finish
 * a cleanup that stopped after the old tags were gone. Deletion still skips every digest a live tag references.
 * @param {{tags: string[], digests: string[]}} snapshot
 * @param {unknown} previous parsed earlier snapshot
 * @returns {{tags: string[], digests: string[]}}
 */
function carryForwardDigests(snapshot, previous) {
  const carried = previous && typeof previous === 'object' ? previous.digests : undefined;
  if (!Array.isArray(carried)) throw new Error('Previous snapshot has no digest list');
  const invalid = carried.filter((digest) => typeof digest !== 'string' || !DIGEST_RE.test(digest));
  if (invalid.length > 0) throw new Error('Previous snapshot contains an invalid digest');
  return { ...snapshot, digests: [...new Set([...snapshot.digests, ...carried])] };
}

/**
 * @param {object} input `{github, owner, repo, name, currentRunId}`; currentRunId is the release run.
 * @returns {Promise<number|null>} run id of the newest unexpired artifact called `name`, or null
 */
async function findPreviousSnapshotRunId({ github, owner, repo, name, currentRunId }) {
  if (!Number.isSafeInteger(currentRunId) || currentRunId <= 0) throw new Error('Current workflow run id is invalid');
  const { data: currentResponse } = await github.rest.actions.getWorkflowRun({ owner, repo, run_id: currentRunId });
  const current = currentResponse.workflow_run || currentResponse;
  if (
    !Number.isSafeInteger(current.workflow_id) ||
    !Number.isSafeInteger(current.repository?.id) ||
    current.head_repository?.id !== current.repository.id
  ) {
    throw new Error('Current workflow run metadata is incomplete');
  }
  if (!trustedSnapshotRun(current)) throw new Error('Current workflow run is not a trusted release source');

  const artifacts = await github.paginate(github.rest.actions.listArtifactsForRepo, { owner, repo, name, per_page: 100 });
  if (!Array.isArray(artifacts)) throw new Error('Snapshot artifact listing is malformed');
  const candidates = artifacts.filter((item) => !item.expired).map((artifact) => {
    const runId = artifact.workflow_run?.id;
    const createdAt = Date.parse(artifact.created_at);
    if (!Number.isSafeInteger(runId) || runId <= 0 || !Number.isFinite(createdAt)) {
      throw new Error('Snapshot artifact metadata is malformed');
    }
    return { runId, createdAt };
  }).filter((artifact) => artifact.runId !== currentRunId).sort((a, b) => b.createdAt - a.createdAt);
  for (const artifact of candidates) {
    const { runId } = artifact;
    const { data: previousResponse } = await github.rest.actions.getWorkflowRun({ owner, repo, run_id: runId });
    const previous = previousResponse.workflow_run || previousResponse;
    if (
      !Number.isSafeInteger(previous.workflow_id) ||
      !Number.isSafeInteger(previous.repository?.id) ||
      !Number.isSafeInteger(previous.head_repository?.id)
    ) {
      throw new Error(`Snapshot workflow run ${runId} metadata is incomplete`);
    }
    if (
      previous.repository.id === current.repository.id &&
      previous.head_repository.id === previous.repository.id &&
      previous.workflow_id === current.workflow_id &&
      trustedSnapshotRun(previous)
    ) {
      return runId;
    }
  }
  return null;
}

function trustedSnapshotRun(run) {
  if (run.event === 'workflow_dispatch') return run.head_branch === 'main';
  return run.event === 'push' && /^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(run.head_branch || '');
}

function printHeader(log, version) {
  log(`Script: ${SCRIPT_NAME}`);
  log(`Description: ${SCRIPT_DESCRIPTION}`);
  log(`Version: ${version || 'unknown'}`);
  log(`Source: ${SCRIPT_SOURCE}`);
  log(`Author: ${SCRIPT_AUTHOR}`);
  log(`Help: ${SCRIPT_HELP}`);
}

async function pruneReplacedImages({ digests, imageName, username, password, version, log = () => {}, fetchImpl = fetch }) {
  printHeader(log, version);
  if (!Array.isArray(digests)) throw new Error('Repository snapshot must be an array of manifest digests');
  if (digests.length === 0) return;
  const token = await fetchRegistryToken({ imageName, username, password, fetchImpl });
  const client = createRegistryClient({ imageName, token, fetchImpl });
  return pruneManifestDigests({ client, digests, log });
}

async function snapshotDockerHub({ imageName, username, password, version, log = () => {}, fetchImpl = fetch }) {
  printHeader(log, version);
  const token = await fetchRegistryToken({ imageName, username, password, scope: 'pull', fetchImpl });
  return snapshotRepository({ client: createRegistryClient({ imageName, token, fetchImpl }) });
}

function createRegistryClient({ imageName, token, fetchImpl = fetch }) {
  const base = `https://registry-1.docker.io/v2/${imageName}`;
  const request = (url, options = {}) => fetchImpl(url, {
    ...options,
    headers: { Authorization: `Bearer ${token}`, ...(options.headers || {}) },
    signal: AbortSignal.timeout(30_000),
    redirect: 'error',
  });
  return {
    async listTags() {
      const tags = [];
      let last = '';
      for (;;) {
        const response = await request(`${base}/tags/list?n=100${last ? `&last=${encodeURIComponent(last)}` : ''}`);
        if (response.status === 404 && tags.length === 0) return tags;
        if (!response.ok) throw new Error(`Listing tags failed: HTTP ${response.status}`);
        const page = (await response.json()).tags || [];
        if (page.length === 0) return tags;
        tags.push(...page);
        const nextLast = page.at(-1);
        if (nextLast === last) throw new Error('Docker Hub tag listing did not advance');
        last = nextLast;
      }
    },
    async getManifest(reference) {
      const response = await request(`${base}/manifests/${encodeURIComponent(reference)}`, { headers: { Accept: ACCEPT } });
      const digest = response.headers.get('docker-content-digest') || '';
      return { status: response.status, digest, body: response.ok ? await response.json() : null };
    },
    async deleteManifest(digest) {
      return (await request(`${base}/manifests/${digest}`, { method: 'DELETE' })).status;
    }
  };
}

async function fetchRegistryToken({ imageName, username, password, scope = 'pull,delete', fetchImpl = fetch }) {
  const url = `https://auth.docker.io/token?service=registry.docker.io&scope=repository:${imageName}:${scope}`;
  const response = await fetchImpl(url, {
    headers: { Authorization: `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}` },
    signal: AbortSignal.timeout(30_000),
    redirect: 'error',
  });
  if (!response.ok) throw new Error(`Docker registry token request failed: HTTP ${response.status}`);
  const { token } = await response.json();
  if (!token) throw new Error('Docker registry token response has no token');
  return token;
}

module.exports = {
  pruneReplacedImage,
  pruneReplacedImages,
  pruneManifestDigests,
  manifestChildren,
  snapshotRepository,
  snapshotDockerHub,
  carryForwardDigests,
  findPreviousSnapshotRunId,
  createRegistryClient,
  fetchRegistryToken,
};
