import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";

const api = "https://www.googleapis.com/drive/v3";
const scope = "https://www.googleapis.com/auth/drive.file";
const archiveType = "application/x-tar";
const folderType = "application/vnd.google-apps.folder";
const fileFields = "id,name,parents,ownedByMe,shared,mimeType,size,sha256Checksum,trashed,appProperties,capabilities(canTrash)";
export const maxBytes = 100 * 1024 * 1024;
export const chunkBytes = 4 * 1024 * 1024;
const minimumFreeBytes = BigInt(2 * maxBytes);
const uploadEndpoint = "https://www.googleapis.com/upload/drive/v3/files";
const temporaryErrors = [408, 429, 500, 502, 503, 504];
const validId = (id) => typeof id === "string" && /^[\w-]{8,150}$/.test(id);
const validDay = (day) => typeof day === "string" && /^\d{4}-\d{2}-\d{2}$/.test(day)
  && Number.isFinite(Date.parse(day)) && new Date(day).toISOString().slice(0, 10) === day;
export const archiveName = (day) => `pupilnest-stage-b-${day}.tar`;
export const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const matched = (file, hash, size) => file.sha256Checksum === hash && file.size === String(size);
const nameOf = (file) => file.appProperties?.day;

export function managed(file, folder, project) {
  const p = file.appProperties;
  return validId(file.id) && file.ownedByMe === true && file.shared === false && file.trashed === false
    && file.mimeType === archiveType && file.parents?.length === 1 && file.parents[0] === folder
    && p?.managed === "pupilnest-stage-b-v1" && p.project === project && validDay(p.day)
    && file.name === archiveName(p.day) && /^[a-f0-9]{64}$/.test(p.sha256 ?? "")
    && ["pending", "verified"].includes(p.state);
}

export function retentionPlan(files, folder, project, latestDay) {
  const verified = files.filter((file) => managed(file, folder, project) && file.appProperties.state === "verified");
  if (verified.some((file) => !matched(file, file.appProperties.sha256, file.appProperties.size))) throw new Error("retained archive metadata mismatch");
  const days = new Set(verified.map(nameOf));
  if (days.size !== verified.length || !days.has(latestDay)) throw new Error("managed daily archive set mismatch");
  if (verified.some((file) => nameOf(file) > latestDay)) return [];
  return verified.sort((a, b) => nameOf(b).localeCompare(nameOf(a))).slice(14);
}

async function request(fetcher, url, init = {}, accepted = [200], retry = false) {
  for (let attempt = 0; attempt < (retry ? 3 : 1); attempt++) {
    let response;
    try {
      response = await fetcher(url, { ...init, redirect: "error", signal: AbortSignal.timeout(35_000) });
    } catch {
      if (!retry || attempt === 2) throw new Error("Drive transport failed");
    }
    if (response && accepted.includes(response.status)) return response;
    if (response && (!retry || attempt === 2 || !temporaryErrors.includes(response.status))) {
      throw new Error(`Drive operation failed (HTTP ${response.status})`);
    }
    await response?.body?.cancel();
    await new Promise((resolve) => setTimeout(resolve, 300 * 2 ** attempt));
  }
  throw new Error("Drive retry limit reached");
}

export async function openDrive(config, fetcher = fetch) {
  const { folder, folderName, project, clientId, clientSecret, refreshToken, owner } = config;
  if (!validId(folder)) throw new Error("invalid backup folder identifier");
  if (typeof folderName !== "string" || !folderName.trim()) throw new Error("invalid backup folder name");
  const token = await (await request(fetcher, "https://oauth2.googleapis.com/token", {
    method: "POST", body: new URLSearchParams({ grant_type: "refresh_token", client_id: clientId,
      client_secret: clientSecret, refresh_token: refreshToken }),
  }, [200], true)).json();
  if (token.scope !== scope || typeof token.access_token !== "string") throw new Error("unexpected Drive authorization scope");
  const auth = { Authorization: `Bearer ${token.access_token}` };
  const call = (url, init = {}, accepted = [200], retry = false) =>
    request(fetcher, url, { ...init, headers: { ...auth, ...init.headers } }, accepted, retry);
  const get = async (path) => (await call(api + path, {}, [200], true)).json();
  const getFile = (id) => get(`/files/${id}?fields=${encodeURIComponent(fileFields)}`);
  const jsonPatch = (id, body) => call(`${api}/files/${id}`, {
    method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });

  async function assertFolder() {
    const about = await get("/about?fields=user(emailAddress),storageQuota(limit,usage,usageInDriveTrash)");
    const f = await get(`/files/${folder}?fields=id,name,mimeType,ownedByMe,shared,trashed,capabilities(canAddChildren)`);
    if (about.user?.emailAddress !== owner || f.id !== folder || f.name !== folderName
        || f.mimeType !== folderType || f.ownedByMe !== true || f.shared !== false || f.trashed !== false
        || f.capabilities?.canAddChildren !== true) throw new Error("restricted backup destination did not match");
    const { limit, usage } = about.storageQuota ?? {};
    if (!/^\d+$/.test(limit ?? "") || !/^\d+$/.test(usage ?? "") || BigInt(limit) - BigInt(usage) < minimumFreeBytes) {
      throw new Error("Drive free-space reserve below 200 MiB");
    }
  }

  async function list() {
    const files = [];
    const pages = new Set();
    let page;
    do {
      const query = new URLSearchParams({ q: `'${folder}' in parents and trashed = false`,
        fields: `nextPageToken,incompleteSearch,files(${fileFields})`, pageSize: "100" });
      if (page) query.set("pageToken", page);
      const result = await get("/files?" + query);
      if (result.incompleteSearch || !Array.isArray(result.files)) throw new Error("Drive list incomplete");
      files.push(...result.files);
      page = result.nextPageToken;
      if (page && pages.has(page)) throw new Error("Drive pagination repeated a token");
      if (page) pages.add(page);
      if (files.length > 1000 || pages.size > 30) throw new Error("Drive folder exceeds scan bound");
    } while (page);
    return files;
  }

  async function verifyCandidate(file, day) {
    if (!managed(file, folder, project) || nameOf(file) !== day
        || !matched(file, file.appProperties.sha256, file.appProperties.size)
        || !/^\d+$/.test(file.size ?? "") || Number(file.size) < 1 || Number(file.size) > maxBytes) {
      throw new Error("remote archive integrity mismatch");
    }
    return file;
  }

  async function publish(path, day) {
    const bytes = await readFile(path);
    if (!bytes.length || bytes.length > maxBytes || !validDay(day)) throw new Error("archive size or day outside bounds");
    const properties = { managed: "pupilnest-stage-b-v1", project, day,
      state: "pending", sha256: sha(bytes), size: String(bytes.length) };
    const { ids } = await get("/files/generateIds?count=1&space=drive");
    const id = ids?.[0];
    if (!validId(id)) throw new Error("invalid allocated archive identifier");
    const started = await call(uploadEndpoint + "?uploadType=resumable", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Upload-Content-Type": archiveType,
        "X-Upload-Content-Length": String(bytes.length) },
      body: JSON.stringify({ id, name: archiveName(day), mimeType: archiveType, parents: [folder], appProperties: properties }),
    }, [200, 201, 409], true);
    if (started.status !== 409) {
      const location = started.headers.get("location");
      const target = location && URL.canParse(location) ? new URL(location) : null;
      if (!target || target.origin + target.pathname !== uploadEndpoint || target.username || target.password
          || target.hash || !target.searchParams.get("upload_id")) throw new Error("unexpected Drive upload session origin");
      await sendChunks(target.href, bytes);
    }
    const uploaded = await verifyCandidate(await getFile(id), day);
    if (!matched(uploaded, properties.sha256, bytes.length)) throw new Error("uploaded archive differs from local archive");
    return markVerified(uploaded, day);
  }

  async function sendChunks(target, bytes) {
    const accepted = [200, 201, 308, 404, ...temporaryErrors];
    const probe = () => call(target, { method: "PUT", headers: {
      "Content-Length": "0", "Content-Range": `bytes */${bytes.length}`,
    } }, [200, 201, 308, 404], true);
    let offset = 0;
    let failures = 0;
    while (offset < bytes.length) {
      const boundary = Math.min(offset + chunkBytes, bytes.length);
      const body = bytes.subarray(offset, boundary);
      let response;
      try {
        response = await call(target, { method: "PUT", headers: {
          "Content-Type": archiveType, "Content-Length": String(body.length),
          "Content-Range": `bytes ${offset}-${boundary - 1}/${bytes.length}`,
        }, body }, accepted);
      } catch (error) {
        if (error?.message !== "Drive transport failed") throw error;
      }
      if (!response || temporaryErrors.includes(response.status)) {
        await response?.body?.cancel();
        if (++failures > 4) throw new Error("Drive upload interruption limit reached");
        response = await probe();
      }
      if (response.status === 200 || response.status === 201) {
        await response.body?.cancel();
        if (boundary !== bytes.length) throw new Error("Drive upload completed before the final chunk");
        return;
      }
      if (response.status === 404) throw new Error("Drive upload session expired");
      const range = response.headers.get("range");
      const last = range === null ? -1 : /^bytes=0-(\d+)$/.exec(range)?.[1];
      const next = Number(last) + 1;
      await response.body?.cancel();
      if (!Number.isSafeInteger(next) || next < offset || next > boundary || next >= bytes.length) {
        throw new Error("unexpected Drive upload acknowledgement");
      }
      if (next === offset && ++failures > 4) throw new Error("Drive upload did not advance");
      offset = next;
    }
    throw new Error("Drive upload completion unconfirmed");
  }

  async function markVerified(file, day) {
    if (file.appProperties.state === "pending") {
      await jsonPatch(file.id, { appProperties: { ...file.appProperties, state: "verified" } });
    }
    const verified = await verifyCandidate(await getFile(file.id), day);
    if (verified.appProperties.state !== "verified") throw new Error("archive verification marker not persisted");
    return verified;
  }

  async function backup(day, createArchive) {
    await assertFolder();
    const files = await list();
    const existing = files.filter((file) => file.name === archiveName(day)
      || (file.appProperties?.managed === "pupilnest-stage-b-v1" && file.appProperties.project === project && nameOf(file) === day));
    if (existing.length > 1) throw new Error("multiple managed archives for the same day");
    const candidate = existing.length
      ? await markVerified(await verifyCandidate(await getFile(existing[0].id), day), day)
      : await publish(await createArchive(), day);
    const toTrash = retentionPlan(await list(), folder, project, day);
    const checked = await Promise.all(toTrash.map(async (file) => {
      const fresh = await verifyCandidate(await getFile(file.id), nameOf(file));
      if (fresh.appProperties.state !== "verified" || fresh.capabilities?.canTrash !== true) throw new Error("retention candidate changed");
      return fresh;
    }));
    if (checked.length) await assertFolder();
    for (const file of checked) {
      await jsonPatch(file.id, { trashed: true });
      if ((await getFile(file.id)).trashed !== true) throw new Error("retention trash not confirmed");
    }
    return { bytes: Number(candidate.size), resumed: existing.length === 1, trashed: checked.length };
  }
  return { backup };
}
