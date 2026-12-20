import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import test from "node:test";
import { archiveName, chunkBytes, openDrive, retentionPlan, sha } from "./drive.mjs";

const folder = "synthetic_folder";
const project = "synthetic-project";
const owner = "owner@example.invalid";
const day = (n) => `2026-12-${String(n).padStart(2, "0")}`;
const bytes = Buffer.alloc(chunkBytes + 2_000_000, 7);
const hash = sha(bytes);
const file = (n, extra = {}) => ({
  id: `synthetic_id_${n}`, name: archiveName(day(n)), parents: [folder], ownedByMe: true, shared: false,
  mimeType: "application/x-tar", size: String(bytes.length), sha256Checksum: hash, trashed: false,
  appProperties: { managed: "pupilnest-stage-b-v1", project, day: day(n), sha256: hash,
    size: String(bytes.length), state: "verified" }, capabilities: { canTrash: true }, ...extra,
});
const list = (length) => Array.from({ length }, (_, i) => file(i + 1));
const config = { folder, project, owner, folderName: "Synthetic Backup Folder", clientId: "local-id", clientSecret: "local-secret", refreshToken: "local-token" };
const scope = "https://www.googleapis.com/auth/drive.file";

test("retention counts verified daily copies, including dates separated by missed days", () => {
  for (const n of [1, 13, 14]) assert.deepEqual(retentionPlan(list(n), folder, project, day(n)), []);
  const retained = [file(1), ...list(16).slice(2), file(18)];
  const manual = file(19, { name: "pupilnest-booking-dev-manual.tar" });
  const unrelated = file(20, { parents: ["different_folder"] });
  const pending = file(21);
  pending.appProperties.state = "pending";
  assert.deepEqual(retentionPlan([...retained, manual, unrelated, pending], folder, project, day(18)).map((f) => f.id),
    ["synthetic_id_3", "synthetic_id_1"]);
  assert.throws(() => retentionPlan(retained, folder, project, day(19)));
  assert.throws(() => retentionPlan([...retained, file(8, { id: "duplicate_copy" })], folder, project, day(18)));
  assert.throws(() => retentionPlan([file(1, { sha256Checksum: "wrong" }), ...list(15).slice(1)], folder, project, day(15)));
});

function fakeDrive({ initial = [], corruptUpload = false, noSpace = false, badScope = false,
  folderShared = false, retryUpload = false, failTrash = false, foreignSession = false,
  expiredSession = false, badRange = false, loseFinalResponse = false } = {}) {
  const files = new Map(initial.map((f) => [f.id, structuredClone(f)]));
  const operations = [];
  let pending;
  let offset = 0;
  const fetcher = async (address, init) => {
    const url = new URL(address);
    const method = init.method ?? "GET";
    const json = (body, status = 200) => Response.json(body, { status });
    assert.equal(init.redirect, "error");
    if (url.hostname === "oauth2.googleapis.com") {
      assert.equal(init.body.get("grant_type"), "refresh_token");
      operations.push("refresh");
      return json({ access_token: "mock-token", scope: badScope ? scope + " another" : scope });
    }
    assert.equal(init.headers.Authorization, "Bearer mock-token");
    if (url.pathname.endsWith("/about")) return json({ user: { emailAddress: owner },
      storageQuota: { limit: "1000000000", usage: noSpace ? "999999999" : "0" } });
    if (url.pathname.endsWith("/generateIds")) return json({ ids: ["synthetic_id_15"] });
    if (url.pathname === "/upload/drive/v3/files") {
      if (method === "POST") {
        operations.push("upload");
        pending = JSON.parse(init.body);
        assert.deepEqual(pending.parents, [folder]);
        assert.equal(pending.id, "synthetic_id_15");
        assert.equal(init.headers["X-Upload-Content-Length"], String(bytes.length));
        return new Response(null, { headers: { location: foreignSession ? "https://redirect.invalid/upload"
          : "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=fake" } });
      }
      assert.equal(method, "PUT");
      assert.ok(pending);
      if (expiredSession) return json({}, 404);
      const range = init.headers["Content-Range"];
      if (range === `bytes */${bytes.length}`) {
        operations.push("probe");
        return files.has(pending.id) ? json({}, 200)
          : new Response(null, { status: 308, headers: { range: `bytes=0-${offset - 1}` } });
      }
      const end = Math.min(offset + chunkBytes, bytes.length);
      assert.equal(range, `bytes ${offset}-${end - 1}/${bytes.length}`);
      assert.deepEqual(init.body, bytes.subarray(offset, end));
      operations.push(`chunk:${offset}`);
      offset = end;
      if (offset === bytes.length) {
        files.set(pending.id, file(15, { appProperties: pending.appProperties,
          sha256Checksum: corruptUpload ? "bad" : hash }));
        if (loseFinalResponse) throw new Error("lost final response");
        return json({}, 201);
      }
      if (retryUpload) throw new Error("mock interrupted response");
      return new Response(null, { status: 308, headers: { range: badRange ? "bytes=1-999" : `bytes=0-${offset - 1}` } });
    }
    if (url.pathname.endsWith("/files")) return json({ files: [...files.values()].filter((f) => !f.trashed) });
    const id = url.pathname.split("/").at(-1);
    if (id === folder) return json({ id, name: "Synthetic Backup Folder", ownedByMe: true,
      mimeType: "application/vnd.google-apps.folder", shared: folderShared, trashed: false, capabilities: { canAddChildren: true } });
    const f = files.get(id);
    if (!f) return json({}, 404);
    if (method === "PATCH") {
      const body = JSON.parse(init.body);
      operations.push(body.trashed ? "trash" : "mark");
      if (body.trashed && failTrash) return json({}, 403);
      Object.assign(f, body);
    } else operations.push(`verify:${id}`);
    return json(f);
  };
  return { fetcher, operations, files };
}

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), "pupilnest-drive-test-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const path = join(dir, "opaque.tar");
  await writeFile(path, bytes);
  return async () => path;
}

test("large upload probes after interruptions, verifies checksum before trash and reruns without a dump", async (t) => {
  const created = await fixture(t);
  const m = fakeDrive({ initial: list(14), retryUpload: true, loseFinalResponse: true });
  const drive = await openDrive(config, m.fetcher);
  assert.deepEqual(await drive.backup(day(15), created), { bytes: bytes.length, resumed: false, trashed: 1 });
  assert.equal(m.operations.filter((op) => op === "upload").length, 1);
  assert.equal(m.operations.filter((op) => op === "probe").length, 2);
  assert.deepEqual(m.operations.filter((op) => op.startsWith("chunk:")), ["chunk:0", `chunk:${chunkBytes}`]);
  assert.ok(m.operations.indexOf("verify:synthetic_id_15") < m.operations.indexOf("mark"));
  assert.ok(m.operations.indexOf("mark") < m.operations.indexOf("trash"));
  assert.deepEqual(await drive.backup(day(15), () => assert.fail("duplicate dump")),
    { bytes: bytes.length, resumed: true, trashed: 0 });
  assert.equal([...m.files.values()].filter((f) => !f.trashed).length, 14);
});

test("wrong scope, shared folder, storage pressure and failed export never trash data", async () => {
  const badScope = fakeDrive({ badScope: true });
  await assert.rejects(openDrive(config, badScope.fetcher), /authorization scope/);
  for (const options of [{ noSpace: true }, { folderShared: true }, {}]) {
    const m = fakeDrive({ initial: list(14), ...options });
    const drive = await openDrive(config, m.fetcher);
    await assert.rejects(drive.backup(day(15), async () => { throw new Error("export failed"); }));
    assert.equal(m.operations.includes("trash"), false);
    assert.equal(m.operations.includes("upload"), false);
  }
});

test("corrupt upload and denied retention report failure without removing existing verified copies", async (t) => {
  const created = await fixture(t);
  for (const options of [{ corruptUpload: true }, { failTrash: true }]) {
    const m = fakeDrive({ initial: list(14), ...options });
    const drive = await openDrive(config, m.fetcher);
    await assert.rejects(drive.backup(day(15), created));
    assert.ok(list(14).every(({ id }) => !m.files.get(id).trashed));
  }
});

test("foreign session URLs, expired sessions and malformed acknowledgements fail closed", async (t) => {
  const created = await fixture(t);
  for (const options of [{ foreignSession: true }, { expiredSession: true }, { badRange: true }]) {
    const m = fakeDrive({ initial: list(14), ...options });
    const drive = await openDrive(config, m.fetcher);
    await assert.rejects(drive.backup(day(15), created));
    assert.equal(m.operations.includes("mark"), false);
    assert.equal(m.operations.includes("trash"), false);
  }
});
