import { spawn, spawnSync } from "node:child_process";
import { createInterface } from "node:readline";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { gunzipSync } from "node:zlib";
import { openDrive, sha, maxBytes } from "./drive.mjs";

const need = (name) => {
  const value = process.env[name];
  if (!value) throw new Error("missing required Stage B configuration");
  return value;
};
const safeEnv = { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, LANG: "C", TZ: "UTC" };
const pg = (name) => join("/usr/lib/postgresql/17/bin", name);
const requireMatch = (condition, message) => { if (!condition) throw new Error(message); };
const run = (file, args, env = safeEnv, input) => {
  const result = spawnSync(file, args, { env, input, timeout: 180_000, encoding: "utf8", maxBuffer: 4 * 1024 * 1024 });
  requireMatch(result.status === 0 && !result.error, "backup tool failed");
  return result.stdout;
};
const dayInLondon = () => new Intl.DateTimeFormat("en-CA", {
  timeZone: "Europe/London", year: "numeric", month: "2-digit", day: "2-digit",
}).format();

export function loadProfile(encoded, digest) {
  requireMatch(encoded.length <= 48000 && /^[A-Za-z0-9+/]+={0,2}$/.test(encoded), "invalid recovery profile encoding");
  const json = gunzipSync(Buffer.from(encoded, "base64"), { maxOutputLength: 512 * 1024 });
  requireMatch(/^[a-f0-9]{64}$/.test(digest) && sha(json) === digest, "recovery profile digest mismatch");
  const profile = JSON.parse(json);
  const identifier = (value) => typeof value === "string" && /^[a-z_][a-z0-9_]{0,62}$/.test(value);
  requireMatch(identifier(profile.namespace) && identifier(profile.reader) &&
    Array.isArray(profile.tables) && profile.tables.length > 0 && profile.tables.every(identifier) &&
    new Set(profile.tables).size === profile.tables.length && profile.tables.includes(profile.requireEmptyTable) &&
    /^[a-z0-9-]+\.pooler\.supabase\.com$/.test(profile.host) &&
    profile.user === profile.reader + "." + profile.project &&
    /^[a-z0-9]{20}$/.test(profile.project) && sha(profile.schema) === profile.schemaHash,
  "recovery profile did not match the permitted scope");
  return profile;
}

export async function buildArchive(dir, {
  fingerprint: expectedFingerprint, key, db, profile, requireTls = true,
  pgTool = pg, gpgTool = "gpg", gpgPath = (path) => path,
}) {
  const fingerprint = expectedFingerprint.toUpperCase();
  const { schema, schemaHash, schemaSource, namespace, reader, project, versions, tables, inventory, requireEmptyTable } = profile;
  requireMatch(sha(schema) === schemaHash, "pinned recovery schema mismatch");
  requireMatch(requireTls || (db.PGHOST === "127.0.0.1" && process.env.GITHUB_ACTIONS !== "true"),
    "unencrypted PostgreSQL transport allowed only in local fixtures");
  requireMatch(/^[A-F0-9]{40}$/.test(fingerprint), "recovery key fingerprint invalid");
  const home = await mkdtemp(join(dir, "gpg-"));
  const gpg = ["--no-options", "--homedir", gpgPath(home), "--batch", "--no-tty"];
  requireMatch(key.trim().startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----")
    && key.trim().endsWith("-----END PGP PUBLIC KEY BLOCK-----")
    && !key.includes("PRIVATE KEY"), "public recovery key required");
  run(gpgTool, [...gpg, "--import"], safeEnv, key);
  const keys = run(gpgTool, [...gpg, "--with-colons", "--list-keys"]).split("\n");
  const primary = keys.findIndex((line) => line.startsWith("pub:"));
  requireMatch(keys.filter((line) => line.startsWith("pub:")).length === 1 &&
    keys[primary + 1]?.split(":")[9] === fingerprint, "recovery key fingerprint mismatch");
  requireMatch(!/^sec:/m.test(run(gpgTool, [...gpg, "--with-colons", "--list-secret-keys"])),
    "unexpected recovery private key");
  requireMatch(/PostgreSQL\) 17\./.test(run(pgTool("pg_dump"), ["--version"])), "unexpected PostgreSQL client major");
  const snapshotSession = spawn(pgTool("psql"), ["-XqAtw", "-v", "ON_ERROR_STOP=1"], {
    env: db, stdio: ["pipe", "pipe", "ignore"],
  });
  const read = createInterface({ input: snapshotSession.stdout });
  const lines = read[Symbol.asyncIterator]();
  const done = new Promise((resolve) => {
    snapshotSession.once("error", () => resolve(false));
    snapshotSession.once("close", (code) => resolve(code === 0));
  });
  snapshotSession.stdin.on("error", () => {});
  const timer = setTimeout(() => snapshotSession.kill(), 240_000);
  const member = join(dir, "data.pgdump.gpg");
  const manifest = join(dir, "recovery.json.gpg");
  const dump = join(dir, "data.pgdump");
  try {
    snapshotSession.stdin.write(`begin isolation level repeatable read read only;\n${inventory}\nselect pg_export_snapshot();\n`);
    const metadata = JSON.parse((await lines.next()).value ?? "null");
    requireMatch(metadata?.major === 17 && metadata.readOnly === "on" && (!requireTls || metadata.tls === true)
      && metadata.reader === reader && metadata.privileged === false && metadata.writable === false,
    "database identity, TLS or privileges did not match");
    requireMatch(JSON.stringify(metadata.tables) === JSON.stringify(tables) && metadata.backupPolicies === tables.length
      && JSON.stringify(metadata.history?.map((row) => row.version)) === JSON.stringify(versions)
      && metadata.owners?.length === metadata.counts[tables.indexOf("tenants")]
      && metadata.counts[tables.indexOf(requireEmptyTable)] === 0, "database recovery scope did not match");
    const snapshot = (await lines.next()).value;
    requireMatch(/^[A-F0-9]+-[A-F0-9]+-\d+$/i.test(snapshot ?? ""), "database snapshot unavailable");
    run(pgTool("pg_dump"), ["--no-password", "--format=custom", "--data-only", "--strict-names",
      "--no-owner", "--no-privileges", "--enable-row-security", "--snapshot", snapshot,
      "--file", dump, ...tables.map((table) => `--table=${namespace}.${table}`)], db);
    requireMatch((await stat(dump)).size < maxBytes, "database dump exceeded archive bound");
    const listing = run(pgTool("pg_restore"), ["--list", dump]);
    requireMatch(tables.every((table) => listing.split("\n")
      .some((line) => line.includes(`TABLE DATA ${namespace} ${table} `))), "dump inventory incomplete");
    snapshotSession.stdin.end("rollback;\n");
    requireMatch(await done, "snapshot transaction did not close cleanly");
    const encrypt = (out, input, path) => run(gpgTool, [...gpg, "--trust-model", "always", "--recipient", fingerprint,
      "--output", gpgPath(out), "--encrypt", ...(path ? [gpgPath(path)] : [])], safeEnv, input);
    encrypt(member, undefined, dump);
    await rm(dump);
    const bytes = await readFile(member);
    requireMatch(bytes.length > 0 && bytes.length < maxBytes, "encrypted dump size outside bounds");
    encrypt(manifest, JSON.stringify({ format: "pupilnest-stage-b-v1", project, schemaSource, schemaHash, schema,
      dataHash: sha(bytes), inventory: metadata, capturedAt: new Date().toISOString() }));
    const archive = join(dir, "encrypted-backup.tar");
    run("tar", ["-cf", archive, "-C", dir, "data.pgdump.gpg", "recovery.json.gpg"]);
    requireMatch(run("tar", ["-tf", archive]).trim().replaceAll("\r\n", "\n") === "data.pgdump.gpg\nrecovery.json.gpg",
      "encrypted archive inventory mismatch");
    return archive;
  } finally {
    clearTimeout(timer);
    snapshotSession.kill();
    read.close();
    await done;
    await rm(dump, { force: true });
  }
}

async function main() {
  process.umask(0o077);
  const profile = loadProfile(need("BACKUP_PROFILE"), need("BACKUP_PROFILE_SHA256"));
  const directory = await mkdtemp(join(tmpdir(), "daily-backup-"));
  let phase = "backup preflight";
  for (const signal of ["SIGINT", "SIGTERM"]) {
    process.once(signal, () => { void rm(directory, { recursive: true, force: true }).finally(() => process.exit(1)); });
  }
  try {
    const day = dayInLondon();
    const drive = await openDrive({ project: profile.project, owner: profile.owner, folderName: profile.folderName,
      folder: need("BACKUP_DRIVE_FOLDER"), clientId: need("BACKUP_DRIVE_CLIENT_ID"),
      clientSecret: need("BACKUP_DRIVE_CLIENT_SECRET"), refreshToken: need("BACKUP_DRIVE_REFRESH_TOKEN") });
    const ca = join(directory, "supabase-ca.pem");
    await writeFile(ca, need("BACKUP_DB_CA"), { mode: 0o600 });
    phase = "backup, remote verification and retention";
    await drive.backup(day, () => buildArchive(directory, {
      profile, fingerprint: need("BACKUP_GPG_FINGERPRINT"), key: need("BACKUP_GPG_PUBLIC_KEY"),
      db: {
        ...safeEnv, PGHOST: profile.host, PGPORT: "5432",
        PGDATABASE: "postgres", PGUSER: profile.user, PGPASSWORD: need("BACKUP_DB_PASSWORD"),
        PGSSLMODE: "verify-full", PGSSLROOTCERT: ca, PGCONNECT_TIMEOUT: "10",
        PGOPTIONS: "-c default_transaction_read_only=on -c statement_timeout=90000 -c lock_timeout=4000",
      },
    }));
    phase = "secure temporary cleanup";
    await rm(directory, { recursive: true, force: true });
    console.log("Encrypted archive verified.");
  } catch (error) {
    const category = /Drive.*(?:401|403)|authorization scope/.test(error?.message) ? "Drive authentication or permission"
      : /free-space|size outside|archive bound/.test(error?.message) ? "storage or archive limit"
      : /integrity|metadata mismatch/.test(error?.message) ? "archive verification" : "check workflow stage";
    console.error(`Stage B failed during ${phase} (${category}).`);
    process.exitCode = 1;
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

if (process.env.GITHUB_ACTIONS === "true") {
  await main().catch(() => { console.error("Stage B configuration or cleanup failed."); process.exitCode = 1; });
}
