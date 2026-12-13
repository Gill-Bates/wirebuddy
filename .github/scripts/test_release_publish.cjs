"use strict";
// .github/scripts/test_release_publish.cjs
// Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { assetMismatch, verifyAssets, publishRelease, attachBuildEvidence } = require("./release_publish.cjs");

const CONTENT = "{}";
const digestOf = (content) => `sha256:${crypto.createHash("sha256").update(content).digest("hex")}`;

// A listed release asset as GitHub reports it; the fake also keeps its bytes for download.
function asset(id, name, { content = CONTENT, state = "uploaded", digest = digestOf(content) } = {}) {
  return { id, name, state, size: Buffer.byteLength(content), digest, content };
}

// A fake GitHub API holding releases and their assets in memory.
function fakeGithub(releases = [], { uploadDigest = true, refSha = "b".repeat(40) } = {}) {
  const calls = [];
  let nextId = 100;
  const byId = (id) => releases.find((release) => release.id === id);
  const github = {
    paginate: async (method, params) => method(params),
    rest: {
      repos: {
        listReleases: async () => releases,
        listReleaseAssets: async ({ release_id }) => byId(release_id).assets.slice(),
        createRelease: async (input) => {
          calls.push(["create", input]);
          refSha = input.target_commitish;
          const release = { id: nextId++, tag_name: input.tag_name, draft: input.draft, assets: [] };
          releases.push(release);
          return { data: release };
        },
        uploadReleaseAsset: async ({ release_id, name, data }) => {
          calls.push(["upload", name]);
          const uploaded = asset(nextId++, name, { content: Buffer.from(data).toString("utf8") });
          if (!uploadDigest) uploaded.digest = null;
          byId(release_id).assets.push(uploaded);
          return { data: uploaded };
        },
        getReleaseAsset: async ({ asset_id }) => {
          calls.push(["download", asset_id]);
          for (const release of releases) {
            const found = release.assets.find((candidate) => candidate.id === asset_id);
            if (found) return { data: Buffer.from(found.content) };
          }
          throw new Error(`no asset ${asset_id}`);
        },
        deleteReleaseAsset: async ({ asset_id }) => {
          calls.push(["delete", asset_id]);
          for (const release of releases) release.assets = release.assets.filter((asset) => asset.id !== asset_id);
        },
        updateReleaseAsset: async ({ asset_id, name }) => {
          calls.push(["rename", name]);
          for (const release of releases) {
            for (const asset of release.assets) if (asset.id === asset_id) asset.name = name;
          }
        },
        updateRelease: async (input) => {
          calls.push(["update", input]);
          Object.assign(byId(input.release_id), { draft: input.draft, body: input.body, tag_name: input.tag_name });
        },
        deleteRelease: async ({ release_id }) => {
          calls.push(["deleteRelease", release_id]);
          releases.splice(releases.indexOf(byId(release_id)), 1);
        },
      },
      git: {
        getRef: async ({ ref }) => {
          calls.push(["getRef", ref]);
          return { data: { object: { sha: refSha } } };
        },
        createRef: async ({ ref, sha }) => {
          calls.push(["createRef", ref, sha]);
          refSha = sha;
        },
        updateRef: async ({ ref, sha, force }) => {
          calls.push(["updateRef", ref, sha, force]);
          refSha = sha;
        },
      },
    },
  };
  return { github, calls, releases };
}

function fixture(t, releases, options) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "release-publish-test-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const releaseNotesFile = path.join(directory, "release-notes.md");
  fs.writeFileSync(releaseNotesFile, "Release notes\n", "utf8");
  const assets = ["amd64", "arm64"].map((arch) => {
    const file = path.join(directory, `trivy-${arch}.json`);
    fs.writeFileSync(file, CONTENT, "utf8");
    return { name: `trivy-${arch}.json`, path: file };
  });
  const fake = fakeGithub(releases, options);
  const core = { info() {} };
  const context = { sha: "a".repeat(40), repo: { owner: "owner", repo: "repo" } };
  return { ...fake, releaseNotesFile, assets, core, context, directory, latestMoved: true };
}

test("assetMismatch names missing, unexpected and duplicate assets", () => {
  assert.equal(assetMismatch(["a", "b"], ["a", "b"]), null);
  assert.match(assetMismatch(["a"], ["a", "b"]), /missing b/);
  assert.match(assetMismatch(["a", "b", "c"], ["a", "b"]), /unexpected c/);
  assert.match(assetMismatch(["a", "a", "b"], ["a", "b"]), /duplicate a/);
});

test("a new release is created as a draft, gets its assets and is then published", async (t) => {
  const f = fixture(t);
  await publishRelease({ ...f, version: "1.2.3" });
  const kinds = f.calls.map(([kind]) => kind);
  assert.equal(kinds[0], "create");
  assert.equal(f.calls[0][1].draft, true);
  assert.equal(f.calls[0][1].target_commitish, "a".repeat(40));
  assert.equal(f.calls[0][1].prerelease, false);
  assert.equal(kinds.at(-1), "update");
  assert.equal(f.calls.at(-1)[1].draft, false);
  assert.deepEqual(f.releases[0].assets.map((asset) => asset.name).sort(), ["trivy-amd64.json", "trivy-arm64.json"]);
});

test("a leftover draft is reused and its stale asset replaced", async (t) => {
  const f = fixture(t, [{ id: 7, tag_name: "v1.2.3", draft: true, assets: [asset(8, "trivy-amd64.json")] }]);
  await publishRelease({ ...f, version: "1.2.3" });
  assert.equal(f.calls.filter(([kind]) => kind === "create").length, 0);
  assert.ok(f.calls.some(([kind, id]) => kind === "delete" && id === 8));
  assert.equal(f.releases[0].draft, false);
  assert.equal(f.releases[0].assets.length, 2);
});

test("a published release requires override before replacement", async (t) => {
  const assets = [asset(1, "trivy-amd64.json"), asset(2, "trivy-arm64.json")];
  const f = fixture(t, [{ id: 7, tag_name: "v1.2.3", draft: false, body: "Release notes\n", assets }]);
  await assert.rejects(publishRelease({ ...f, version: "1.2.3" }), /enable override/);
  assert.deepEqual(f.calls, []);
});

test("override moves an existing release tag even when its notes and assets already match", async (t) => {
  const assets = [asset(1, "trivy-amd64.json"), asset(2, "trivy-arm64.json")];
  const sourceSha = "c".repeat(40);
  const f = fixture(t, [{ id: 7, tag_name: "v1.2.3", draft: false, body: "Release notes\n", assets }]);
  await publishRelease({ ...f, version: "1.2.3", overrideExisting: true, sourceSha });
  assert.deepEqual(f.calls.filter(([kind]) => kind === "updateRef"), [["updateRef", "tags/v1.2.3", sourceSha, true]]);
});

test("override replaces a published release whose notes name another image with a verified new one", async (t) => {
  const assets = [asset(1, "trivy-amd64.json"), asset(2, "trivy-arm64.json")];
  const sourceSha = "c".repeat(40);
  const f = fixture(t, [{ id: 7, tag_name: "v1.2.3", draft: false, body: "Index digest: old\n", assets }]);
  await publishRelease({ ...f, version: "1.2.3", overrideExisting: true, sourceSha });
  const kinds = f.calls.map(([kind]) => kind);
  const create = f.calls.find(([kind]) => kind === "create")[1];
  assert.equal(create.tag_name, "v1.2.3-rebuild");
  assert.equal(create.draft, true);
  // The old release goes only after the draft's assets are verified, right before publishing.
  assert.ok(kinds.lastIndexOf("upload") < kinds.indexOf("deleteRelease"));
  assert.equal(kinds.indexOf("deleteRelease"), kinds.length - 2);
  const update = f.calls.at(-1)[1];
  assert.equal(update.tag_name, "v1.2.3");
  assert.equal(update.target_commitish, sourceSha);
  assert.equal(update.draft, false);
  assert.deepEqual(f.releases.map((release) => release.id), [100]);
  assert.equal(f.releases[0].body, "Release notes\n");
  assert.deepEqual(f.releases[0].assets.map((asset) => asset.name).sort(), ["trivy-amd64.json", "trivy-arm64.json"]);
});

test("a published release with a missing asset is replaced by one with the full set", async (t) => {
  const f = fixture(t, [{ id: 7, tag_name: "v1.2.3", draft: false, body: "Release notes\n", assets: [asset(1, "trivy-amd64.json")] }]);
  await publishRelease({ ...f, version: "1.2.3", overrideExisting: true });
  assert.equal(f.releases.length, 1);
  assert.equal(f.releases[0].tag_name, "v1.2.3");
  assert.deepEqual(f.releases[0].assets.map((asset) => asset.name).sort(), ["trivy-amd64.json", "trivy-arm64.json"]);
  assert.equal(f.releases[0].draft, false);
});

test("a failed draft verification keeps the published release", async (t) => {
  const assets = [asset(1, "trivy-amd64.json"), asset(2, "trivy-arm64.json")];
  const f = fixture(t, [{ id: 7, tag_name: "v1.2.3", draft: false, body: "old\n", assets }], { uploadDigest: false });
  const getReleaseAsset = f.github.rest.repos.getReleaseAsset;
  f.github.rest.repos.getReleaseAsset = async (input) => (input.asset_id >= 100 ? { data: Buffer.from("tampered") } : getReleaseAsset(input));
  await assert.rejects(publishRelease({ ...f, version: "1.2.3", overrideExisting: true }), /not ready to publish/);
  assert.equal(f.calls.filter(([kind]) => kind === "deleteRelease").length, 0);
  assert.ok(f.releases.some((release) => release.id === 7 && !release.draft));
});

test("a run interrupted after deleting the old release publishes the staged draft", async (t) => {
  const staged = { id: 9, tag_name: "v1.2.3-rebuild", draft: true, assets: [asset(10, "trivy-amd64.json")] };
  const f = fixture(t, [staged]);
  await publishRelease({ ...f, version: "1.2.3", overrideExisting: true });
  assert.equal(f.calls.filter(([kind]) => kind === "create").length, 0);
  assert.deepEqual(f.releases.map((release) => [release.id, release.tag_name, release.draft]), [[9, "v1.2.3", false]]);
});

test("a published staging release is a conflict and nothing is written", async (t) => {
  const assets = [asset(1, "trivy-amd64.json"), asset(2, "trivy-arm64.json")];
  const f = fixture(t, [
    { id: 7, tag_name: "v1.2.3", draft: false, body: "old\n", assets },
    { id: 9, tag_name: "v1.2.3-rebuild", draft: false, assets: [] },
  ]);
  await assert.rejects(publishRelease({ ...f, version: "1.2.3", overrideExisting: true }), /already published; clean up manually/);
  assert.deepEqual(f.calls, []);
});

test("empty notes or a missing asset file fail before any write", async (t) => {
  const f = fixture(t);
  fs.writeFileSync(f.releaseNotesFile, "  \n", "utf8");
  await assert.rejects(publishRelease({ ...f, version: "1.2.3" }), /release notes are empty/);
  fs.writeFileSync(f.releaseNotesFile, "Notes\n", "utf8");
  await assert.rejects(
    publishRelease({ ...f, version: "1.2.3", assets: [{ name: "x.json", path: path.join(f.directory, "missing.json") }] }),
    /ENOENT/,
  );
  assert.deepEqual(f.calls, []);
});

test("a prerelease version is flagged as prerelease", async (t) => {
  const f = fixture(t);
  await publishRelease({ ...f, version: "1.2.3-rc.1" });
  assert.equal(f.calls[0][1].prerelease, true);
  assert.equal(f.calls[0][1].tag_name, "v1.2.3-rc.1");
});

const publishCalls = (calls) => calls.filter(([kind, input]) => kind === "update" && input.draft === false);

test("make_latest follows latestMoved on first publish and on a published update", async (t) => {
  for (const [latestMoved, expected] of [
    [true, "true"],
    [false, "false"],
  ]) {
    const fresh = fixture(t);
    await publishRelease({ ...fresh, version: "1.2.3", latestMoved });
    assert.equal(publishCalls(fresh.calls)[0][1].make_latest, expected);
    const assets = [asset(1, "trivy-amd64.json"), asset(2, "trivy-arm64.json")];
    const rerun = fixture(t, [{ id: 7, tag_name: "v1.2.3", draft: false, body: "old\n", assets }]);
    await publishRelease({ ...rerun, version: "1.2.3", latestMoved, overrideExisting: true });
    assert.equal(publishCalls(rerun.calls)[0][1].make_latest, expected);
  }
});

test("a prerelease is never marked latest", async (t) => {
  const f = fixture(t);
  await publishRelease({ ...f, version: "1.2.3-rc.1", latestMoved: true });
  assert.equal(publishCalls(f.calls)[0][1].make_latest, "false");
});

test("a missing latestMoved fails before any write", async (t) => {
  const f = fixture(t);
  await assert.rejects(publishRelease({ ...f, version: "1.2.3", latestMoved: undefined }), /latestMoved must be a boolean/);
  assert.deepEqual(f.calls, []);
});

test("verifyAssets reports state, size and digest problems", async (t) => {
  const f = fixture(t);
  const files = [{ name: "a.json", size: 2, sha256: digestOf(CONTENT).slice(7) }];
  const verify = (assets) => verifyAssets({ github: f.github, owner: "o", repo: "r", assets, files });
  assert.equal(await verify([asset(1, "a.json")]), null);
  assert.match(await verify([asset(1, "a.json", { state: "starter" })]), /a\.json is in state starter/);
  assert.match(await verify([asset(1, "a.json", { content: "{ }" })]), /a\.json has 3 bytes, expected 2/);
  assert.match(await verify([asset(1, "a.json", { digest: digestOf("[]") })]), /a\.json has digest/);
  assert.match(await verify([]), /missing a\.json/);
});

test("without an API digest the asset is downloaded and hashed", async (t) => {
  const f = fixture(t);
  const files = [{ name: "a.json", size: 2, sha256: digestOf(CONTENT).slice(7) }];
  f.releases.push({ id: 9, assets: [asset(1, "a.json", { digest: null }), asset(2, "b.json", { content: "[]", digest: null })] });
  const verify = (assets) => verifyAssets({ github: f.github, owner: "o", repo: "r", assets, files });
  assert.equal(await verify([f.releases[0].assets[0]]), null);
  const wrong = { ...f.releases[0].assets[1], name: "a.json" };
  assert.match(await verify([wrong]), /a\.json has digest/);
  assert.ok(f.calls.some(([kind]) => kind === "download"));
});

test("a release is published when uploads carry no digest and the downloaded bytes match", async (t) => {
  const f = fixture(t, [], { uploadDigest: false });
  await publishRelease({ ...f, version: "1.2.3" });
  assert.equal(publishCalls(f.calls).length, 1);
  assert.ok(f.calls.some(([kind]) => kind === "download"));
});

test("an uploaded asset with the wrong size fails before publishing", async (t) => {
  const f = fixture(t);
  const upload = f.github.rest.repos.uploadReleaseAsset;
  f.github.rest.repos.uploadReleaseAsset = async (input) => {
    const result = await upload(input);
    result.data.size += 1;
    return result;
  };
  await assert.rejects(publishRelease({ ...f, version: "1.2.3" }), /not ready to publish: .*bytes, expected/);
  assert.equal(publishCalls(f.calls).length, 0);
});

test("a published release whose assets changed after publishing fails", async (t) => {
  const f = fixture(t);
  const update = f.github.rest.repos.updateRelease;
  f.github.rest.repos.updateRelease = async (input) => {
    await update(input);
    for (const listed of f.releases[0].assets) listed.digest = digestOf("tampered");
  };
  await assert.rejects(publishRelease({ ...f, version: "1.2.3" }), /was published but its assets differ/);
});

// A maintenance build attaches build-bound evidence to the published release of its version.
function buildFixture(t, releases, buildId = "7") {
  const f = fixture(t, releases);
  const assets = ["amd64", "arm64"].map((arch) => {
    const file = path.join(f.directory, `build-${arch}.json`);
    fs.writeFileSync(file, CONTENT, "utf8");
    return { name: `trivy-build.${buildId}-${arch}.json`, path: file };
  });
  return { ...f, assets, buildId };
}

const published = (assets = []) => [{ id: 7, tag_name: "v1.2.3", draft: false, body: "Original notes\n", assets }];

test("assetMismatch with additive ignores the assets of other builds", () => {
  assert.equal(assetMismatch(["a", "other"], ["a"], { additive: true }), null);
  assert.match(assetMismatch(["other"], ["a"], { additive: true }), /missing a/);
  assert.match(assetMismatch(["a", "a"], ["a"], { additive: true }), /duplicate a/);
  assert.equal(assetMismatch(["a", "other", "other"], ["a"], { additive: true }), null);
});

test("a maintenance build attaches its reports and leaves the release itself untouched", async (t) => {
  const old = [asset(1, "trivy-amd64.json"), asset(2, "trivy-build.6-amd64.json")];
  const f = buildFixture(t, published(old));
  await attachBuildEvidence({ ...f, version: "1.2.3" });
  const names = f.releases[0].assets.map((a) => a.name).sort();
  assert.deepEqual(names, ["trivy-amd64.json", "trivy-build.6-amd64.json", "trivy-build.7-amd64.json", "trivy-build.7-arm64.json"]);
  assert.ok(!f.calls.some(([kind]) => ["create", "update", "delete"].includes(kind)));
  assert.equal(f.releases[0].body, "Original notes\n");
});

test("rerunning the same maintenance build is a no-op", async (t) => {
  const f = buildFixture(t, published());
  await attachBuildEvidence({ ...f, version: "1.2.3" });
  const before = f.calls.length;
  await attachBuildEvidence({ ...f, version: "1.2.3" });
  assert.deepEqual(f.calls.slice(before).filter(([kind]) => kind !== "download"), []);
});

test("maintenance retry recovers a verified staging asset after a rename failure", async (t) => {
  const f = buildFixture(t, published());
  const update = f.github.rest.repos.updateReleaseAsset;
  let failOnce = true;
  f.github.rest.repos.updateReleaseAsset = async (input) => {
    if (failOnce && input.name === "trivy-build.7-amd64.json") {
      failOnce = false;
      throw new Error("transient rename failure");
    }
    return update(input);
  };

  await assert.rejects(attachBuildEvidence({ ...f, version: "1.2.3" }), /transient rename failure/);
  assert.ok(f.releases[0].assets.some((candidate) => candidate.name === "trivy-build.7-amd64.json.staging"));

  await attachBuildEvidence({ ...f, version: "1.2.3" });
  assert.ok(f.releases[0].assets.some((candidate) => candidate.name === "trivy-build.7-amd64.json"));
  assert.ok(!f.releases[0].assets.some((candidate) => candidate.name.endsWith(".staging")));
});

test("a partially attached build gets only the missing report", async (t) => {
  const f = buildFixture(t, published([asset(1, "trivy-build.7-amd64.json")]));
  await attachBuildEvidence({ ...f, version: "1.2.3" });
  assert.deepEqual(f.calls.filter(([kind]) => kind === "upload").map(([, name]) => name), ["trivy-build.7-arm64.json.staging"]);
  assert.equal(f.releases[0].assets.length, 2);
});

test("existing evidence with other content is a conflict and stays untouched", async (t) => {
  const f = buildFixture(t, published([asset(1, "trivy-build.7-amd64.json", { content: '{"other":1}' })]));
  await assert.rejects(attachBuildEvidence({ ...f, version: "1.2.3" }), /conflicts with this build/);
  assert.ok(!f.calls.some(([kind]) => ["upload", "delete", "rename"].includes(kind)));
});

test("maintenance evidence needs a published release and build-bound names", async (t) => {
  const missing = buildFixture(t, []);
  await assert.rejects(attachBuildEvidence({ ...missing, version: "1.2.3" }), /no published release v1.2.3/);
  const draft = buildFixture(t, [{ id: 7, tag_name: "v1.2.3", draft: true, assets: [] }]);
  await assert.rejects(attachBuildEvidence({ ...draft, version: "1.2.3" }), /no published release/);
  const other = buildFixture(t, published(), "8");
  await assert.rejects(attachBuildEvidence({ ...other, buildId: "7", version: "1.2.3" }), /not bound to build.7/);
  await assert.rejects(attachBuildEvidence({ ...other, buildId: "x", version: "1.2.3" }), /invalid build id/);
});
