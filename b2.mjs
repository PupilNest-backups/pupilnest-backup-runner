import { createHash } from "node:crypto";
import { readFile, stat } from "node:fs/promises";

export const maxBytes = 100 * 1024 * 1024;
export const sha = (input) => createHash("sha256").update(input).digest("hex");
const prefix = "stage-b/";
const capabilities = ["deleteFiles", "listBuckets", "listFiles", "readFiles", "writeFiles"];
const validId = (id) => typeof id === "string" && /^[\w-]{8,200}$/.test(id);
const sha256 = (value) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const validDay = (day) => /^\d{4}-\d{2}-\d{2}$/.test(day) && Number.isFinite(Date.parse(day))
  && new Date(day).toISOString().slice(0, 10) === day;
const check = (condition, message) => { if (!condition) throw new Error(message); };

function providerUrl(value, host, path, allowQuery = false) {
  const url = new URL(value);
  check(url.protocol === "https:" && !url.username && !url.password && !url.port &&
    (allowQuery || !url.search) && !url.hash && host.test(url.hostname) && path.test(url.pathname), "unexpected storage endpoint");
  return url;
}

export async function openB2({ bucketId, keyId, key }, fetcher = fetch) {
  check(validId(bucketId) && validId(keyId) && /^[A-Za-z0-9_+/=-]{8,200}$/.test(key), "invalid storage configuration");
  async function request(url, init) {
    let response;
    try {
      response = await fetcher(url, { ...init, redirect: "error", signal: AbortSignal.timeout(45_000) });
    } catch {
      throw new Error("storage transport failed");
    }
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(response.status === 401 || response.status === 403
        ? "storage permission or usage limit" : "storage operation failed");
    }
    return response;
  }
  const authorization = await (await request("https://api.backblazeb2.com/b2api/v4/b2_authorize_account", {
    headers: { Authorization: "Basic " + Buffer.from(keyId + ":" + key).toString("base64") },
  })).json();
  const { accountId, authorizationToken } = authorization;
  const { allowed, apiUrl, downloadUrl, s3ApiUrl } = authorization.apiInfo?.storageApi ?? {};
  check(validId(accountId) && typeof authorizationToken === "string" &&
    allowed?.buckets?.length === 1 && allowed.buckets[0].id === bucketId && allowed.namePrefix === prefix &&
    Array.isArray(allowed.capabilities) && JSON.stringify([...allowed.capabilities].sort()) === JSON.stringify(capabilities),
  "storage credential scope mismatch");
  providerUrl(s3ApiUrl, /^s3\.eu-central-\d{3}\.backblazeb2\.com$/, /^\/$/);
  const api = providerUrl(apiUrl, /^api\d+\.backblazeb2\.com$/, /^\/$/);
  const download = providerUrl(downloadUrl, /^f\d+\.backblazeb2\.com$/, /^\/$/);
  const post = async (operation, payload) => (await request(new URL("/b2api/v4/" + operation, api), {
    method: "POST", headers: { Authorization: authorizationToken, "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  })).json();
  const { buckets } = await post("b2_list_buckets", { accountId, bucketId });
  check(buckets?.length === 1 && buckets[0].bucketId === bucketId &&
    buckets[0].bucketType === "allPrivate" && Array.isArray(buckets[0].lifecycleRules) &&
    buckets[0].lifecycleRules.length === 0, "storage bucket is not private or has lifecycle rules");

  async function inventory() {
    const archives = new Map(), markers = new Map();
    let cursor = {};
    for (let page = 0; page < 4; page++) {
      const result = await post("b2_list_file_versions", { bucketId, prefix, maxFileCount: 100, ...cursor });
      check(Array.isArray(result.files), "storage inventory unavailable");
      for (const file of result.files) {
        const name = /^stage-b\/(\d{4}-\d{2}-\d{2})\.(tar|verified)$/.exec(file.fileName ?? "");
        check(name && validDay(name[1]) && validId(file.fileId) && file.bucketId === bucketId && file.action === "upload",
          "unexpected managed storage object");
        const [ , day, type ] = name;
        const records = type === "tar" ? archives : markers;
        const info = file.fileInfo;
        check(!records.has(day) && info?.format === "encrypted-daily-v1" && sha256(info.sha256)
          && (type === "tar" ? Number.isSafeInteger(file.contentLength) && file.contentLength > 0 && file.contentLength <= maxBytes
            : file.contentLength === 1 && validId(info["archive-id"])), "invalid or duplicate managed version");
        records.set(day, file);
      }
      if (result.nextFileName == null && result.nextFileId == null) {
        check(archives.size <= 15 && markers.size <= 16, "managed storage limit");
        for (const [day, marker] of markers) {
          const archive = archives.get(day);
          if (archive) check(marker.fileInfo["archive-id"] === archive.fileId && marker.fileInfo.sha256 === archive.fileInfo.sha256,
            "archive verification marker mismatch");
        }
        return { archives, markers };
      }
      check(typeof result.nextFileName === "string" && result.nextFileName.startsWith(prefix) &&
        validId(result.nextFileId) &&
        (result.nextFileName !== cursor.startFileName || result.nextFileId !== cursor.startFileId), "invalid storage inventory cursor");
      cursor = { startFileName: result.nextFileName, startFileId: result.nextFileId };
    }
    throw new Error("storage inventory exceeds bound");
  }

  async function upload(fileName, bytes, hash, archiveId) {
    const target = await post("b2_get_upload_url", { bucketId });
    check(target.bucketId === bucketId && typeof target.authorizationToken === "string", "upload authorization mismatch");
    const url = providerUrl(target.uploadUrl, /^pod-[\d-]+\.(?:backblazeb2|backblaze)\.com$/,
      /^\/b2api\/v[1-4]\/b2_upload_file(?:\/[\w-]+\/[\w-]+)?$/, true);
    if (url.search) {
      check(url.pathname.endsWith("/b2_upload_file") && url.searchParams.size === 2 &&
        url.searchParams.get("bucket") === bucketId && validId(url.searchParams.get("cvt")), "upload URL bucket mismatch");
    } else {
      check(url.pathname.split("/")[4] === bucketId, "upload URL bucket mismatch");
    }
    if (archiveId) check(validId(archiveId), "invalid archive reference");
    const result = await (await request(url, { method: "POST", body: bytes, headers: {
      Authorization: target.authorizationToken, "Content-Type": "application/octet-stream",
      "Content-Length": String(bytes.length), "X-Bz-File-Name": encodeURIComponent(fileName),
      "X-Bz-Content-Sha1": createHash("sha1").update(bytes).digest("hex"),
      "X-Bz-Info-format": "encrypted-daily-v1", "X-Bz-Info-sha256": hash,
      ...(archiveId ? { "X-Bz-Info-archive-id": archiveId } : {}),
    } })).json();
    check(result.bucketId === bucketId && result.fileName === fileName && validId(result.fileId)
      && result.contentLength === bytes.length && result.fileInfo?.sha256 === hash, "upload result mismatch");
    return result;
  }

  async function verify(archive) {
    const url = new URL("/b2api/v4/b2_download_file_by_id", download);
    url.searchParams.set("fileId", archive.fileId);
    const response = await request(url, { headers: { Authorization: authorizationToken } });
    const reader = response.body.getReader();
    const hash = createHash("sha256");
    let size = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        size += value.byteLength;
        check(size <= archive.contentLength && size <= maxBytes, "archive integrity size mismatch");
        hash.update(value);
      }
    } finally {
      await reader.cancel();
    }
    check(size === archive.contentLength && hash.digest("hex") === archive.fileInfo.sha256, "archive integrity mismatch");
  }

  async function remove({ fileName, fileId }) {
    const deleted = await post("b2_delete_file_version", { fileName, fileId });
    check(deleted.fileName === fileName && deleted.fileId === fileId, "pruned version could not be confirmed");
  }

  async function backup(day, createArchive) {
    check(validDay(day), "invalid backup day");
    let { archives, markers } = await inventory();
    check([...archives.keys(), ...markers.keys()].every((date) => date <= day), "future archive in storage");
    check([...archives.keys()].every((date) => date === day || markers.has(date)), "prior unverified archive requires review");
    let archive = archives.get(day);
    if (!archive) {
      check(!markers.has(day) && archives.size < 15 &&
        [...archives.keys()].filter((date) => markers.has(date)).length <= 14, "managed storage limit or orphaned current marker");
      const path = await createArchive();
      const info = await stat(path);
      check(info.isFile() && info.size > 0 && info.size <= maxBytes, "archive outside size limit");
      const bytes = await readFile(path);
      check(bytes.length === info.size, "local archive size changed");
      archive = await upload(prefix + day + ".tar", bytes, sha(bytes));
    }
    if (!markers.has(day)) {
      await verify(archive);
      await upload(prefix + day + ".verified", Buffer.from("1"), archive.fileInfo.sha256, archive.fileId);
    }
    ({ archives, markers } = await inventory());
    check(archives.get(day)?.fileId === archive.fileId && markers.get(day)?.fileInfo["archive-id"] === archive.fileId,
      "verified replacement missing");
    const older = [...archives.keys()].filter((date) => markers.has(date)).sort().reverse().slice(14);
    check(older.length <= 1, "unexpected retention overflow");
    for (const date of older) await remove(archives.get(date));
    for (const [date, marker] of markers) {
      if (older.includes(date) || !archives.has(date)) await remove(marker);
    }
    const final = await inventory();
    check(final.archives.size <= 14 && final.archives.size === final.markers.size &&
      final.archives.get(day)?.fileId === archive.fileId, "final retention inventory mismatch");
  }

  return { backup };
}
