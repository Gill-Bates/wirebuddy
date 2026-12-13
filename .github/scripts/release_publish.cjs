"use strict";
// .github/scripts/release_publish.cjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates

const crypto = require("node:crypto");
const fs = require("node:fs");

const SCRIPT_NAME = "release_publish.cjs";
const SCRIPT_DESCRIPTION = "Create the GitHub Release as a draft, attach the scan reports, verify them and publish.";
const SCRIPT_SOURCE = ".github/scripts/release_publish.cjs";
const SCRIPT_AUTHOR = "Gill-Bates";
const SCRIPT_HELP = `https://github.com/Gill-Bates/wirebuddy/blob/main/${SCRIPT_SOURCE}`;

// Returns a problem description, or null when the release carries exactly the expected assets.
// With `additive`, assets of other builds on the same release are not a problem.
function assetMismatch(actual, expected, { additive = false } = {}) {
  const missing = expected.filter((name) => !actual.includes(name));
  const extra = additive ? [] : actual.filter((name) => !expected.includes(name));
  const duplicates = actual.filter((name, index) => actual.indexOf(name) !== index && (!additive || expected.includes(name)));
  const problems = [];
  if (missing.length) problems.push(`missing ${missing.join(", ")}`);
  if (extra.length) problems.push(`unexpected ${extra.join(", ")}`);
  if (duplicates.length) problems.push(`duplicate ${duplicates.join(", ")}`);
  return problems.length ? problems.join("; ") : null;
}

const sha256 = (data) => crypto.createHash("sha256").update(data).digest("hex");

// Returns a problem description, or null when the listed assets are exactly the expected
// files, fully uploaded, with their size and SHA-256. The API digest is used where GitHub
// reports one; otherwise the asset is downloaded and hashed, so a file of the right name
// but the wrong content is never accepted.
async function verifyAssets({ github, owner, repo, assets, files, additive = false }) {
  const mismatch = assetMismatch(
    assets.map((asset) => asset.name),
    files.map((file) => file.name),
    { additive },
  );
  if (mismatch) return mismatch;
  const problems = [];
  for (const file of files) {
    const asset = assets.find((candidate) => candidate.name === file.name);
    if (asset.state !== "uploaded") problems.push(`${file.name} is in state ${asset.state}`);
    if (asset.size !== file.size) problems.push(`${file.name} has ${asset.size} bytes, expected ${file.size}`);
    let actual;
    if (asset.digest) {
      actual = asset.digest;
    } else {
      const { data } = await github.rest.repos.getReleaseAsset({
        owner,
        repo,
        asset_id: asset.id,
        headers: { accept: "application/octet-stream" },
      });
      actual = `sha256:${sha256(Buffer.from(data))}`;
    }
    if (actual !== `sha256:${file.sha256}`) problems.push(`${file.name} has digest ${actual}, expected sha256:${file.sha256}`);
  }
  return problems.length ? problems.join("; ") : null;
}

async function moveReleaseTag({ github, owner, repo, tagName, sourceSha }) {
  const ref = `tags/${tagName}`;
  let current;
  try {
    ({ data: current } = await github.rest.git.getRef({ owner, repo, ref }));
  } catch (error) {
    if (error.status !== 404) throw error;
    await github.rest.git.createRef({ owner, repo, ref: `refs/${ref}`, sha: sourceSha });
    return;
  }
  if (current.object.sha === sourceSha) return;
  await github.rest.git.updateRef({ owner, repo, ref, sha: sourceSha, force: true });
}

async function publishRelease({ github, context, core, version, releaseNotesFile, assets, latestMoved, sourceSha = context.sha, overrideExisting = false }) {
  core.info(`Script: ${SCRIPT_NAME}`);
  core.info(`Description: ${SCRIPT_DESCRIPTION}`);
  core.info(`Version: ${context.sha || "unknown"}`);
  core.info(`Source: ${SCRIPT_SOURCE}`);
  core.info(`Author: ${SCRIPT_AUTHOR}`);
  core.info(`Help: ${SCRIPT_HELP}`);

  const body = fs.readFileSync(releaseNotesFile, "utf8");
  if (!body.trim()) throw new Error("release notes are empty");
  if (!Array.isArray(assets) || assets.length === 0) throw new Error("no release assets given");
  // GitHub marks a published release "Latest" unless told otherwise, so the Docker `latest`
  // decision must be passed explicitly; a missing value fails instead of defaulting.
  if (typeof latestMoved !== "boolean") throw new Error("latestMoved must be a boolean");
  // Read every asset before the first write, so a missing report cannot leave a half-built draft.
  const files = assets.map((asset) => {
    const data = fs.readFileSync(asset.path);
    return { name: asset.name, data, size: data.length, sha256: sha256(data) };
  });
  for (const file of files) {
    if (file.data.length === 0) throw new Error(`release asset ${file.name} is empty`);
  }

  const tagName = `v${version}`;
  const { owner, repo } = context.repo;
  const fields = { owner, repo, tag_name: tagName, name: `WireBuddy ${version}`, body, prerelease: version.includes("-") };
  if (!/^[0-9a-f]{40}$/.test(sourceSha || "")) throw new Error("sourceSha must be a commit SHA");
  // GitHub "Latest" follows the Docker `latest` decision; a prerelease is never "Latest".
  const makeLatest = latestMoved && !fields.prerelease ? "true" : "false";

  // listReleases also returns drafts (getReleaseByTag does not), so a draft left
  // behind by an interrupted run is reused instead of duplicated.
  const releases = await github.paginate(github.rest.repos.listReleases, { owner, repo, per_page: 100 });
  const original = releases.find((candidate) => candidate.tag_name === tagName);
  // A replacement is staged as a draft under its own tag name until it is verified.
  const stagedTagName = `${tagName}-rebuild`;
  const staged = releases.find((candidate) => candidate.tag_name === stagedTagName);
  if (staged && !staged.draft) throw new Error(`replacement release ${stagedTagName} is already published; clean up manually`);
  let release = original;
  const listAssets = async () =>
    github.paginate(github.rest.repos.listReleaseAssets, { owner, repo, release_id: release.id, per_page: 100 });
  const assetProblem = async () => verifyAssets({ github, owner, repo, assets: await listAssets(), files });

  const published = Boolean(original && !original.draft);
  if (published) {
    if (!overrideExisting) throw new Error(`release ${tagName} already exists; enable override to replace it`);
    const problem = await assetProblem();
    if (!problem && (original.body || "") === body) {
      await moveReleaseTag({ github, owner, repo, tagName, sourceSha });
      core.info(`Release ${tagName} is already published with these notes and the expected assets`);
      return;
    }
    // Replaced, not edited in place: a new release shows this run's date and commit.
    core.info(`Replacing published release ${tagName} with this run's image and reports`);
  }
  const replaced = published ? original : null;
  // A staged draft also covers a run interrupted after the old release was deleted.
  if (published || !original) release = staged;
  if (!release) {
    // target_commitish pins the tag to the commit this run built, not the default branch.
    const draftTagName = published ? stagedTagName : tagName;
    ({ data: release } = await github.rest.repos.createRelease({ ...fields, tag_name: draftTagName, target_commitish: sourceSha, draft: true }));
    core.info(`Created draft release ${draftTagName}`);
  }

  // Run artifacts expire; release assets keep the links in the body valid. Each report is
  // uploaded under a staging name first, so an existing asset is replaced only once its
  // successor is in place.
  for (const file of files) {
    const stagingName = `${file.name}.staging`;
    const existing = await listAssets();
    for (const stale of existing.filter((asset) => asset.name === stagingName)) {
      await github.rest.repos.deleteReleaseAsset({ owner, repo, asset_id: stale.id });
    }
    const { data: uploaded } = await github.rest.repos.uploadReleaseAsset({
      owner,
      repo,
      release_id: release.id,
      name: stagingName,
      data: file.data,
      headers: { "content-type": "application/json", "content-length": file.data.length },
    });
    for (const previous of existing.filter((asset) => asset.name === file.name)) {
      await github.rest.repos.deleteReleaseAsset({ owner, repo, asset_id: previous.id });
    }
    await github.rest.repos.updateReleaseAsset({ owner, repo, asset_id: uploaded.id, name: file.name });
    core.info(`Attached ${file.name}`);
  }

  const problem = await assetProblem();
  if (problem) throw new Error(`Release ${tagName} is not ready to publish: ${problem}`);
  if (original || staged || overrideExisting) await moveReleaseTag({ github, owner, repo, tagName, sourceSha });
  if (replaced) {
    await github.rest.repos.deleteRelease({ owner, repo, release_id: replaced.id });
    core.info(`Deleted the replaced release ${tagName} after the new draft was verified`);
  }
  await github.rest.repos.updateRelease({
    ...fields,
    release_id: release.id,
    target_commitish: sourceSha,
    draft: false,
    make_latest: makeLatest,
  });
  // Read back after publishing: what the release now carries is what users download.
  const finalProblem = await assetProblem();
  if (finalProblem) throw new Error(`Release ${tagName} was published but its assets differ: ${finalProblem}`);
  core.info(`${replaced ? "Replaced" : "Published"} release ${tagName} (make_latest=${makeLatest})`);
}

const BUILD_ID_RE = /^[1-9][0-9]{0,8}$/;

// Attaches one maintenance build's scan reports to the already published release of its version.
// The evidence of a build is immutable: an existing asset with other content is a conflict.
async function attachBuildEvidence({ github, context, core, version, buildId, assets }) {
  if (!BUILD_ID_RE.test(String(buildId))) throw new Error(`invalid build id: ${buildId}`);
  if (!Array.isArray(assets) || assets.length === 0) throw new Error("no release assets given");
  const files = assets.map((asset) => {
    if (!asset.name.startsWith(`trivy-build.${buildId}-`)) {
      throw new Error(`asset ${asset.name} is not bound to build.${buildId}`);
    }
    const data = fs.readFileSync(asset.path);
    if (data.length === 0) throw new Error(`release asset ${asset.name} is empty`);
    return { name: asset.name, data, size: data.length, sha256: sha256(data) };
  });
  const tagName = `v${version}`;
  const { owner, repo } = context.repo;
  const releases = await github.paginate(github.rest.repos.listReleases, { owner, repo, per_page: 100 });
  const release = releases.find((candidate) => candidate.tag_name === tagName);
  if (!release || release.draft) {
    throw new Error(`no published release ${tagName}; a maintenance build needs the original release`);
  }
  const listAssets = async () =>
    github.paginate(github.rest.repos.listReleaseAssets, { owner, repo, release_id: release.id, per_page: 100 });
  for (const file of files) {
    let existing = await listAssets();
    const stagingName = `${file.name}.staging`;
    const staged = existing.filter((asset) => asset.name === stagingName);
    let recovered = false;
    for (const leftover of staged) {
      const stagingFile = { ...file, name: stagingName };
      const stagingProblem = await verifyAssets({ github, owner, repo, assets: [leftover], files: [stagingFile] });
      const finalPresent = existing.some((asset) => asset.name === file.name);
      if (!stagingProblem && !finalPresent) {
        await github.rest.repos.updateReleaseAsset({ owner, repo, asset_id: leftover.id, name: file.name });
        core.info(`Recovered staged asset ${file.name}`);
        recovered = true;
        break;
      }
      await github.rest.repos.deleteReleaseAsset({ owner, repo, asset_id: leftover.id });
    }
    if (recovered) continue;
    existing = await listAssets();
    const present = existing.filter((asset) => asset.name === file.name);
    if (present.length === 0) {
      const { data: uploaded } = await github.rest.repos.uploadReleaseAsset({
        owner,
        repo,
        release_id: release.id,
        name: stagingName,
        data: file.data,
        headers: { "content-type": "application/json", "content-length": file.data.length },
      });
      await github.rest.repos.updateReleaseAsset({ owner, repo, asset_id: uploaded.id, name: file.name });
      core.info(`Attached ${file.name}`);
      continue;
    }
    const conflict = await verifyAssets({ github, owner, repo, assets: present, files: [file], additive: true });
    if (conflict) throw new Error(`Immutable evidence ${file.name} of ${tagName} conflicts with this build: ${conflict}`);
    core.info(`${file.name} is already attached with identical content`);
  }
  const problem = await verifyAssets({ github, owner, repo, assets: await listAssets(), files, additive: true });
  if (problem) throw new Error(`Release ${tagName} lacks build.${buildId} evidence: ${problem}`);
}

module.exports = { assetMismatch, verifyAssets, publishRelease, attachBuildEvidence };
