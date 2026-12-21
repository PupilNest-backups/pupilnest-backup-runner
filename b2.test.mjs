import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile, truncate } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { maxBytes, openB2, sha } from "./b2.mjs";

const config = { bucketId: "testbucket00001", keyId: "test-key-id", key: "test-key-secret" };
const day = (n) => "2026-01-" + String(n).padStart(2, "0");
const body = Buffer.from("synthetic archive");
const json = (value, status = 200) => Response.json(value, { status });
const prefix = "stage-b/";
const archiveName = (n) => prefix + day(n) + ".tar";
const markerName = (n) => prefix + day(n) + ".verified";

function mock(options = {}) {
  const objects = [];
  const actions = [];
  const settings = { ...options };
  const make = (fileName, bytes, archiveId, hash = sha(bytes)) => {
    const obj = { fileName, contentLength: bytes.length, fileId: "version-" + (objects.length + actions.length + 1),
      bucketId: config.bucketId, action: "upload", fileInfo: { format: "encrypted-daily-v1", sha256: hash,
        ...(archiveId ? { "archive-id": archiveId } : {}) }, bytes };
    objects.push(obj);
    return obj;
  };
  for (const n of options.days ?? []) {
    const archive = make(archiveName(n), body);
    make(markerName(n), Buffer.from("1"), archive.fileId, archive.fileInfo.sha256);
  }
  make("manual/recovery.tar", body);
  async function fetcher(input, init) {
    const url = new URL(input);
    assert.equal(init.redirect, "error");
    const operation = url.pathname.split("/").at(-1);
    actions.push(operation);
    if (operation === "b2_authorize_account") {
      assert.equal(url.origin, "https://api.backblazeb2.com");
      return json({ accountId: "test-account", authorizationToken: "dummy-token", apiInfo: { storageApi: {
        apiUrl: "https://api001.backblazeb2.com", downloadUrl: "https://f001.backblazeb2.com",
        s3ApiUrl: "https://s3." + (settings.region ?? "eu-central-003") + ".backblazeb2.com",
        allowed: { buckets: [{ id: config.bucketId }], namePrefix: settings.prefix ?? prefix,
          capabilities: settings.capabilities ?? ["readFiles", "listFiles", "writeFiles", "deleteFiles", "listBuckets"] },
      } } });
    }
    if (operation === "b2_list_buckets") return json({ buckets: [{ bucketId: config.bucketId,
      bucketType: settings.public ? "allPublic" : "allPrivate", lifecycleRules: settings.lifecycle ?? [] }] });
    if (operation === "b2_list_file_versions") {
      assert.equal(JSON.parse(init.body).prefix, prefix);
      return json({ files: objects.filter(file => file.fileName.startsWith(prefix)).map(({ bytes, ...file }) => file),
        nextFileId: null, nextFileName: null });
    }
    if (operation === "b2_get_upload_url") return json({ bucketId: config.bucketId,
      authorizationToken: "dummy-upload-token", uploadUrl: settings.uploadUrl ??
        "https://pod-000-1005-03.backblaze.com/b2api/v4/b2_upload_file?cvt=c001_v0001005_t0027&bucket=" + config.bucketId });
    if (url.pathname.includes("/b2_upload_file")) {
      const headers = new Headers(init.headers);
      const obj = make(decodeURIComponent(headers.get("x-bz-file-name")), init.body,
        headers.get("x-bz-info-archive-id"), headers.get("x-bz-info-sha256"));
      if (settings.ambiguous && obj.fileName.endsWith(".tar")) throw new Error("connection dropped after upload");
      const { bytes, ...result } = obj;
      return json(result);
    }
    if (operation === "b2_download_file_by_id") {
      if (settings.quota) return json({ code: "download_cap_exceeded" }, 403);
      const file = objects.find(item => item.fileId === url.searchParams.get("fileId"));
      assert.ok(file);
      return new Response(settings.corrupt ? Buffer.alloc(file.bytes.length) : file.bytes);
    }
    if (operation === "b2_delete_file_version") {
      const { fileName, fileId } = JSON.parse(init.body);
      const index = objects.findIndex(file => file.fileName === fileName && file.fileId === fileId);
      assert.ok(index >= 0);
      assert.ok(fileName.startsWith(prefix));
      if (settings.failMarkerDelete && fileName.endsWith(".verified")) return json({}, 503);
      objects.splice(index, 1);
      return json({ fileId, fileName });
    }
    assert.fail("unexpected storage operation");
  }
  return { objects, actions, fetcher, settings, make };
}

async function localArchive(t) {
  const dir = await mkdtemp(join(tmpdir(), "backup-test-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, "archive.tar");
  await writeFile(file, body);
  return file;
}

test("first backup and same-day rerun keep one verified version and preserve manual archives", async (t) => {
  const m = mock();
  const store = await openB2(config, m.fetcher);
  const path = await localArchive(t);
  await store.backup(day(1), () => path);
  await store.backup(day(1), () => assert.fail("same day must not export again"));
  assert.equal(m.actions.filter(a => a === "b2_download_file_by_id").length, 1);
  assert.equal(m.objects.length, 3);
});

test("verify readback and publish marker before pruning the fifteenth recovery point", async (t) => {
  const m = mock({ days: Array.from({ length: 14 }, (_, i) => i + 1) });
  const store = await openB2(config, m.fetcher);
  const path = await localArchive(t);
  await store.backup(day(16), () => path);
  assert.ok(m.actions.indexOf("b2_download_file_by_id") < m.actions.lastIndexOf("b2_upload_file"));
  assert.ok(m.actions.lastIndexOf("b2_upload_file") < m.actions.indexOf("b2_delete_file_version"));
  assert.equal(m.objects.filter(file => file.fileName.endsWith(".verified")).length, 14);
  assert.ok(!m.objects.some(file => file.fileName === archiveName(1)));
  assert.ok(m.objects.some(file => file.fileName === "manual/recovery.tar"));
});

test("reconcile a committed upload after an ambiguous response, without writing a second version", async (t) => {
  const m = mock({ ambiguous: true });
  const store = await openB2(config, m.fetcher);
  const path = await localArchive(t);
  await assert.rejects(store.backup(day(1), () => path), /storage transport/);
  await store.backup(day(1), () => assert.fail("do not replace existing ciphertext"));
  assert.equal(m.objects.filter(file => file.fileName === archiveName(1)).length, 1);
});

test("corrupt or quota-blocked readback preserves all verified copies", async (t) => {
  const path = await localArchive(t);
  for (const options of [{ corrupt: true }, { quota: true }]) {
    const m = mock({ ...options, days: Array.from({ length: 14 }, (_, i) => i + 1) });
    const store = await openB2(config, m.fetcher);
    await assert.rejects(store.backup(day(15), () => path), /integrity|usage limit/);
    assert.equal(m.objects.filter(file => file.fileName.endsWith(".verified")).length, 14);
    assert.ok(!m.actions.includes("b2_delete_file_version"));
    await assert.rejects(store.backup(day(16), () => assert.fail("no second pending archive")), /prior unverified/);
  }
});

test("requires EU, one exact credential prefix, private bucket and no lifecycle rules", async () => {
  for (const options of [{ region: "us-west-001" }, { prefix: "other/" }, { public: true },
    { lifecycle: [{}] }, { capabilities: ["all"] }]) {
    await assert.rejects(openB2(config, mock(options).fetcher), /endpoint|scope|not private/);
  }
});

test("rejects foreign upload URLs and a wrong bucket before sending archive or token", async (t) => {
  const path = await localArchive(t);
  for (const uploadUrl of ["https://other.invalid/b2api/v4/b2_upload_file",
    "https://pod-000-1005-03.backblaze.com/b2api/v4/b2_upload_file?cvt=c001_v0001005_t0027&bucket=wrong"]) {
    const m = mock({ uploadUrl });
    const store = await openB2(config, m.fetcher);
    await assert.rejects(store.backup(day(1), () => path), /endpoint|bucket mismatch/);
    assert.ok(!m.actions.includes("b2_upload_file"));
  }
});

test("rejects oversize input and duplicated version inventory before upload or pruning", async (t) => {
  const path = await localArchive(t);
  await truncate(path, maxBytes + 1);
  const m = mock();
  const store = await openB2(config, m.fetcher);
  await assert.rejects(store.backup(day(1), () => path), /size limit/);
  m.make(archiveName(1), body);
  m.make(archiveName(1), body);
  await assert.rejects(store.backup(day(1), () => path), /duplicate/);
  assert.ok(!m.actions.includes("b2_upload_file"));
  assert.ok(!m.actions.includes("b2_delete_file_version"));
});

test("a full 100 MiB archive uploads and verifies as a single bounded object", async (t) => {
  const path = await localArchive(t);
  await truncate(path, maxBytes);
  const m = mock({ uploadUrl: "https://pod-000-1007-13.backblazeb2.com/b2api/v4/b2_upload_file/"
    + config.bucketId + "/c001_v0001007_t0042" });
  const store = await openB2(config, m.fetcher);
  await store.backup(day(1), () => path);
  assert.equal(m.objects.find(file => file.fileName === archiveName(1)).contentLength, maxBytes);
  assert.ok(m.objects.some(file => file.fileName === markerName(1)));
});

test("recovers an orphaned verification marker after interrupted pruning", async (t) => {
  const m = mock({ days: Array.from({ length: 14 }, (_, i) => i + 1), failMarkerDelete: true });
  const store = await openB2(config, m.fetcher);
  const path = await localArchive(t);
  await assert.rejects(store.backup(day(15), () => path), /storage operation/);
  assert.ok(!m.objects.some(file => file.fileName === archiveName(1)));
  assert.ok(m.objects.some(file => file.fileName === markerName(1)));
  m.settings.failMarkerDelete = false;
  await store.backup(day(15), () => assert.fail("do not export again"));
  assert.ok(!m.objects.some(file => file.fileName === markerName(1)));
});
