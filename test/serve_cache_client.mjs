// Runs the published Smithers cache clients against an installed serve-cache.
// Each run writes a new directory under the one the caller supplies and leaves it there.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { access, mkdir, mkdtemp, readdir, readFile, rename, symlink, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";

const READ = "Fixture-Client-Read-3141";
const WRITE = "Fixture-Client-Write-5926";
const UNKNOWN = "Fixture-Client-Unknown-5358";
const STORED_AT = "2026-12-01T00:00:00.000Z";
const FIRST_FENCED_CLIENT = "1.0.0-rc.24";
const TIMEOUT = 10_000;

if (process.argv.length !== 6) {
  throw new Error("Usage: node test/serve_cache_client.mjs <installed-binary> <sqlite-library> <node_modules> <directory>");
}
const [binary, sqlite, packages, directory] = process.argv.slice(2).map((path) => resolve(path));
const scratch = await mkdtemp(join(directory, "run-"));
const root = join(scratch, "cache");
await mkdir(root, { mode: 0o700 });
await symlink(packages, join(scratch, "node_modules"), "dir");
const { version } = JSON.parse(await readFile(join(packages, "@smthrs/build-cli/package.json"), "utf8"));

const transcript = [];
const { endpoint, stop } = await serve();
try {
  const { openCache } = await load("build.mjs", [["{ openCache }", "@smthrs/build-cli/Cache"]]);
  const caches = [];
  await fencedPublication(openCache, caches);
  const stored = await roundTrip(openCache, caches);
  await refusals(openCache, caches, stored);
  await artifactClient(stored);
  await corruption(openCache, caches, stored);
  await Promise.all(caches.map((cache) => cache.close()));
} finally {
  await stop();
}
for (const line of transcript) console.log(line);
console.log(`serve-cache client interop passed with @smthrs/build-cli ${version}`);
console.log(`transcript sha256 ${sha256(transcript.join("\n"))}`);

// Newer clients publish under a lease held by a cobuild coordinator. This
// service has none, so it must refuse the publication instead of storing it.
// This runs first so that an older client fails here with its version named.
async function fencedPublication(openCache, caches) {
  const id = sha256("cobuild");
  const owner = id.slice(0, 32);
  const acquire = await wire(`/cobuild/${id}`, { method: "POST", body: JSON.stringify({ op: "acquire", owner }) });
  assert.equal(acquire.status, 404);

  const result = build("fenced", []);
  const path = `/ac/${result.key}`;
  const outcomes = [];
  const holder = await workspace(openCache, caches);
  await holder.cache.put(result.key, result, {
    cobuild: { id, owner, isCurrent: () => true, onPublish: (published) => outcomes.push(published) },
  });
  const outdated = `@smthrs/build-cli ${version} does not send cobuild fences; install ${FIRST_FENCED_CLIENT} or later`;
  assert.equal(outcomes.length, 1, outdated);
  assert.deepEqual(
    { published: outcomes[0], stored: (await wire(path)).status },
    { published: false, stored: 404 },
    "serve-cache stored a result for a cobuild lease nobody can hold",
  );
  assert.deepEqual(holder.warnings, []);

  const body = JSON.stringify({ keyDigest: result.key, result });
  const partial = await wire(path, { method: "PUT", headers: { "smithers-cobuild-id": id }, body });
  assert.equal(partial.status, 400);
  await holder.cache.put(result.key, result);
  assert.equal((await wire(path)).status, 200);
  record("fenced", { coordinator: acquire.status, published: outcomes[0], partial: partial.status });
}

// One workspace publishes and a clean one restores the verified bytes.
async function roundTrip(openCache, caches) {
  const text = Buffer.from("compiled output\n");
  const bytes = Buffer.from(Uint8Array.from({ length: 70_000 }, (_, index) => (index * 31) % 251));
  const publisher = await workspace(openCache, caches);
  const files = [
    { path: "out/app.txt", digest: await publisher.capture(text) },
    { path: "out/données.bin", digest: await publisher.capture(bytes) },
  ];
  const result = build("roundtrip", files);
  await publisher.cache.put(result.key, result);
  const reader = await workspace(openCache, caches, { writeToken: () => undefined });
  const restored = await reader.cache.get(result.key);
  assert.deepEqual(restored?.output, result.output);
  assert.equal(restored.label, result.label);
  for (const { digest } of files) assert.equal(sha256(await readFile(reader.blob(digest))), digest);
  assert.deepEqual([publisher.warnings, reader.warnings], [[], []]);
  const envelope = await wire(`/ac/${result.key}`, {}, READ);
  assert.equal(envelope.status, 200);
  record("roundtrip", { key: result.key, files, envelope: sha256(envelope.body) });
  return { result, files, bytes, envelope: envelope.body };
}

// The first result wins, readers cannot publish, and unknown callers cannot read.
async function refusals(openCache, caches, { result, bytes, envelope }) {
  const rival = await workspace(openCache, caches);
  const digest = await rival.capture(bytes);
  await rival.cache.put(result.key, build("roundtrip", [{ path: "out/app.txt", digest }]));
  assert.equal((await wire(`/ac/${result.key}`, {}, READ)).body, envelope);
  assert.match(rival.warnings.join("\n"), /conflict; keeping the first published result/);
  record("conflict", { warnings: rival.warnings });

  const denied = build("denied", []);
  const readOnly = await workspace(openCache, caches, { writeToken: () => READ });
  await readOnly.cache.put(denied.key, denied);
  assert.equal((await wire(`/ac/${denied.key}`)).status, 404);
  const stranger = await workspace(openCache, caches, { readToken: () => UNKNOWN });
  assert.equal(await stranger.cache.get(result.key), null);
  assert.ok(readOnly.warnings.length > 0 && stranger.warnings.length > 0);
  record("credentials", { readOnly: readOnly.warnings, stranger: stranger.warnings });
}

// The Effect artifact client reads and writes the same content store.
async function artifactClient({ files }) {
  const { digestLayer, Effect, fetchLayer, Layer, make } = await load("artifacts.mjs", [
    ["{ make }", "@smthrs/artifacts/RemoteArtifacts"],
    ["* as Effect", "effect/Effect"],
    ["* as Layer", "effect/Layer"],
    ["{ layer as fetchLayer }", "effect/http/FetchHttpClient"],
    ["{ layerWebCrypto as digestLayer }", "effect/crypto/Digest"],
  ]);
  const services = Layer.merge(fetchLayer, digestLayer);
  const run = (token, use, options = {}) => {
    const store = make({ endpoint, headers: { authorization: `Bearer ${token}` }, ...options });
    return store.pipe(Effect.flatMap(use), Effect.provide(services), Effect.runPromise);
  };
  const absent = sha256("absent");
  const missing = await run(READ, (store) => store.findMissing([absent, ...files.map((file) => file.digest)]));
  assert.deepEqual(missing, [absent]);
  const whole = Buffer.from("sent whole after the ranged probe is refused");
  const digest = await run(WRITE, (store) => store.put(new Uint8Array(whole)), { chunkBytes: 8 });
  assert.equal(digest, sha256(whole));
  assert.deepEqual(Buffer.from(await run(READ, (store) => store.get(digest))), whole);
  const refused = await run(READ, (store) => Effect.flip(store.put(new Uint8Array(Buffer.from("refused")))));
  assert.equal(refused._tag, "@smthrs/artifacts/ArtifactStoreError");
  record("artifacts", { missing, digest, refused: refused.message });
}

// An artifact whose stored bytes changed is never restored. Repairing it is enough to recover.
async function corruption(openCache, caches, { result, files, bytes }) {
  const { digest } = files[1];
  const object = await findObject(digest);
  const replace = async (contents) => {
    await writeFile(`${object}.next`, contents, { mode: 0o600 });
    await rename(`${object}.next`, object);
  };
  const damaged = Buffer.from(bytes);
  damaged[4096] ^= 1;
  await replace(damaged);
  const victim = await workspace(openCache, caches);
  assert.equal(await victim.cache.get(result.key), null);
  await assert.rejects(access(victim.blob(digest)), { code: "ENOENT" });
  assert.ok(victim.warnings.length > 0);
  await replace(bytes);
  const recovered = await workspace(openCache, caches);
  assert.deepEqual((await recovered.cache.get(result.key))?.output, result.output);
  record("corruption", { warnings: victim.warnings, recovered: recovered.warnings });
}

async function serve() {
  const args = ["--cache-root", root, "--sqlite-library", sqlite, "--namespace", "fixture/clients", "--port", "0"];
  const server = spawn(binary, ["serve-cache", ...args], {
    env: { CACHE_READ_TOKEN: sha256(READ), CACHE_WRITE_TOKEN: sha256(WRITE) },
    stdio: ["ignore", "pipe", "inherit"],
  });
  const exited = once(server, "exit");
  const [line] = await Promise.race([
    once(createInterface({ input: server.stdout }), "line"),
    exited.then(([code]) => assert.fail(`serve-cache exited with ${code} before listening`)),
    delay(TIMEOUT, undefined, { ref: false }).then(() => assert.fail("serve-cache did not start")),
  ]);
  const address = /listening on (http:\/\/127\.0\.0\.1:\d+)$/.exec(line)?.[1];
  assert.ok(address, "serve-cache did not announce a loopback address");
  return {
    endpoint: address,
    stop: async () => {
      server.kill("SIGTERM");
      const [code] = await exited;
      assert.equal(code, 128 + 15, "serve-cache did not join on SIGTERM");
    },
  };
}

async function workspace(openCache, caches, options = {}) {
  const workspaceRoot = join(scratch, `workspace-${caches.length}`);
  await mkdir(workspaceRoot);
  const warnings = [];
  const cache = await openCache({
    workspaceRoot,
    endpoint,
    readToken: () => READ,
    writeToken: () => WRITE,
    warn: (line) => warnings.push(line),
    ...options,
  });
  caches.push(cache);
  const blob = (digest) => join(workspaceRoot, ".flows", "cas", digest);
  const capture = async (contents) => {
    const digest = sha256(contents);
    await mkdir(dirname(blob(digest)), { recursive: true });
    await writeFile(blob(digest), contents);
    return digest;
  };
  return { blob, cache, capture, warnings };
}

// Imports public package exports the way a consumer resolves them.
async function load(name, exports) {
  const entry = join(scratch, name);
  await writeFile(entry, exports.map(([names, from]) => `export ${names} from ${JSON.stringify(from)};\n`).join(""));
  return import(pathToFileURL(entry).href);
}

// Finds a stored object by content, without assuming the store's layout.
async function findObject(digest) {
  for (const entry of await readdir(root, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const path = join(entry.parentPath, entry.name);
    if (sha256(await readFile(path)) === digest) return path;
  }
  return assert.fail(`no stored object holds ${digest}`);
}

function build(name, files) {
  return {
    key: sha256(`serve-cache-client/${name}`),
    target: "Build",
    label: `//:${name}`,
    exitOk: true,
    output: { kind: "build", manifests: [], files },
    storedAt: STORED_AT,
  };
}

async function wire(path, init = {}, token = WRITE) {
  const headers = { authorization: `Bearer ${token}`, "content-type": "application/json", ...init.headers };
  const response = await fetch(`${endpoint}${path}`, { ...init, headers });
  return { status: response.status, body: await response.text() };
}

function record(step, facts) {
  transcript.push(JSON.stringify({ step, ...facts }));
}

function sha256(contents) {
  return createHash("sha256").update(contents).digest("hex");
}
