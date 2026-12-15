import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter, once } from "node:events";
import { createServer } from "node:http";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as wait } from "node:timers/promises";
import { acquireOllamaLease, discoverOllama, ollamaHardware, OllamaLifecycle } from "../dist/ollamaLifecycle.mjs";
import { loopbackTransport, probeOllama, pullOllamaModel, removeOllamaModel, resolveEndpoint } from "../dist/aiProvider.mjs";

const base = "http://127.0.0.1:11434";
const endpoint = resolveEndpoint("local", "ollama", base, "");
// A simulated server must not inherit an obsolete developer model store.
const setup = { executable: "", models: tmpdir(), roots: [], autoStart: true };
const signal = () => new AbortController().signal;
const ready = { kind: "ready", version: "0.40.21", models: [{ name: "local:1b", bytes: 42 }] };

test("standard installation wins, explicit portable paths take precedence, and project executables are excluded", () => {
  const root = mkdtempSync(join(tmpdir(), "sentinel-ollama-discovery-"));
  try {
    const workspace = join(root, "project");
    const local = join(root, "appdata");
    const installed = join(local, "Programs", "Ollama", "ollama.exe");
    const portable = join(root, "portable", "ollama.exe");
    const projectExe = join(workspace, "ollama.exe");
    const env = { LOCALAPPDATA: local, PATH: workspace };
    const defaults = { ...setup, roots: [workspace] };
    mkdirSync(workspace);
    writeFileSync(projectExe, "");
    assert.equal(discoverOllama(defaults, env, "win32"), undefined);
    mkdirSync(join(local, "Programs", "Ollama"), { recursive: true });
    mkdirSync(join(root, "portable"));
    writeFileSync(installed, "");
    writeFileSync(portable, "");
    assert.equal(discoverOllama(defaults, env, "win32"), installed);
    assert.equal(discoverOllama({ ...defaults, executable: portable }, env, "win32"), portable);
    assert.equal(discoverOllama({ ...defaults, executable: projectExe }, env, "win32"), undefined);
    assert.equal(discoverOllama({ ...defaults, executable: "ollama.exe" }, env, "win32"), undefined);
    assert.equal(discoverOllama(defaults, env, "linux"), undefined);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

function rig(overrides = {}) {
  let child;
  let launches = 0;
  let terminations = 0;
  let releases = 0;
  let clock = 0;
  const states = [];
  const deps = {
    discover: () => join(tmpdir(), "ollama.exe"),
    verifyBinary: async () => true,
    verifyPort: async () => true,
    probe: async (_target, _signal, transport) => child
      ? (overrides.modelProbe?.(transport) ?? ready) : { kind: "absent" },
    acquire: async () => () => { releases++; },
    launch: (_file, env) => {
      assert.equal(env.OLLAMA_HOST, "127.0.0.1:11434");
      assert.equal(env.OLLAMA_NO_CLOUD, "1");
      assert.equal(env.OLLAMA_CONTEXT_LENGTH, "2048");
      launches++;
      child = new EventEmitter();
      child.pid = 501;
      child.exitCode = null;
      child.once("exit", () => { child = undefined; });
      return child;
    },
    terminate: async (found) => {
      assert.equal(found, child);
      terminations++;
      found.emit("exit");
    },
    delay: async () => {},
    now: () => clock,
    startupMs: 100,
    ...overrides,
  };
  const service = new OllamaLifecycle((state) => states.push(state), deps);
  return {
    service, states, deps, counts: () => [launches, terminations, releases],
    connect: (allowed = setup, mayStart = true, cancel = signal()) => service.ready(endpoint, allowed, mayStart, cancel),
    exit: () => child.emit("exit"),
    clock: (time) => { clock = time; },
  };
}

test("a stopped installation waits for authorization and concurrent requests share one owned server", async () => {
  const f = rig();
  await assert.rejects(f.connect({ ...setup, autoStart: false }), /approve/);
  await assert.rejects(f.connect(setup, false), /installed and stopped/);
  assert.deepEqual(f.counts(), [0, 0, 0]);
  const results = await Promise.all([f.connect(), f.connect(), f.connect()]);
  assert.ok(results.every(({ managed }) => managed?.cloudOffVerified && typeof managed.transport === "function"));
  assert.equal(f.states.at(-1).owned, true);
  assert.ok(f.states.some(({ phase }) => phase === "starting"));
  await f.service.stop();
  await f.service.stop();
  assert.deepEqual(f.counts(), [1, 1, 1]);
});

test("an immediate retry waits for a cancelled caller's probe and starts a fresh one", async () => {
  let probes = 0;
  const f = rig({ probe: async () => { probes++; await wait(5); return ready; } });
  const caller = new AbortController();
  const first = assert.rejects(f.connect(setup, true, caller.signal), /cancelled/);
  caller.abort();
  const retry = f.connect();
  await first;
  assert.equal((await retry).kind, "ready");
  assert.equal(probes, 2);
});

test("a live external server works without installation or permission and is never terminated", async () => {
  const f = rig({ discover: () => undefined, probe: async () => ready });
  assert.equal((await f.connect({ ...setup, autoStart: false })).managed, undefined);
  assert.equal(f.states.at(-1).owned, false);
  await f.service.stop();
  f.service.dispose();
  assert.deepEqual(f.counts(), [0, 0, 0]);
});

test("an explicit startup waits out a passive stopped check and launches once", async () => {
  const f = rig();
  const passive = assert.rejects(f.connect(setup, false), /installed and stopped/);
  const explicit = f.connect();
  await passive;
  assert.ok((await explicit).managed?.cloudOffVerified);
  await f.service.stop();
  assert.deepEqual(f.counts(), [1, 1, 1]);
});

test("a recognized external server with a temporarily unavailable model list is retried without launching", async () => {
  let attempts = 0;
  const f = rig({ probe: async () => ++attempts <= 2 ? { kind: "warming" } : ready });
  assert.equal((await f.connect()).managed, undefined);
  assert.equal(attempts, 3);
  assert.deepEqual(f.counts(), [0, 0, 0]);
});

test("signed Ollama 0.12.11 and unverified versions still start but cannot send project data without consent", async () => {
  for (const version of ["0.12.11", "99.0.0", "0.40.21-rc1", "0.40.21+custom"]) {
    const f = rig({ modelProbe: () => ({ ...ready, version }) });
    try {
      const result = await f.connect();
      assert.equal(result.version, version);
      assert.equal(typeof result.managed?.transport, "function");
      assert.equal(result.managed.cloudOffVerified, false);
      assert.match(f.states.at(-1).detail, /require consent/);
    } finally {
      await f.service.stop();
    }
  }
});

test("managed cloud-off trust uses the connected peer's version and expires with the child", async () => {
  let authenticatedVersion = "0.12.11";
  let authenticatedProbes = 0;
  const f = rig({ modelProbe: (transport) => {
    if (!transport) return ready;
    authenticatedProbes++;
    return authenticatedVersion ? { ...ready, version: authenticatedVersion } : { kind: "unreachable" };
  } });
  try {
    const older = await f.connect();
    assert.equal(older.version, "0.12.11");
    assert.equal(older.managed.cloudOffVerified, false);
    authenticatedVersion = undefined;
    const unverified = await f.connect();
    assert.equal(unverified.managed.cloudOffVerified, false);
    assert.equal(unverified.managed.identity, older.managed.identity);
    f.exit();
    authenticatedVersion = "0.40.21";
    const supported = await f.connect();
    assert.equal(supported.managed.cloudOffVerified, true);
    assert.notEqual(supported.managed.identity, older.managed.identity, "even a reused PID must get a new identity");
    assert.equal(authenticatedProbes, 3);
  } finally {
    await f.service.stop();
  }
});

test("managed readiness refuses an unsigned binary and a compatible listener with a different owner", async () => {
  const unsigned = rig({ verifyBinary: async () => false });
  await assert.rejects(unsigned.connect(), /signature/);
  assert.deepEqual(unsigned.counts(), [0, 0, 1]);
  const conflict = rig({ verifyPort: async () => false });
  await assert.rejects(conflict.connect(), /port owner/);
  assert.deepEqual(conflict.counts(), [1, 1, 1]);
});

test("guarded HTTP transport rechecks the connected socket before sending each request", async () => {
  let requests = 0;
  let verified = true;
  const fixture = createServer((_request, response) => {
    requests++;
    response.end("{}");
  });
  fixture.listen(0, "127.0.0.1");
  await once(fixture, "listening");
  try {
    const url = "http://127.0.0.1:" + fixture.address().port + "/api/chat";
    const transport = loopbackTransport(async (endpoint, clientPort) =>
      verified && endpoint.href === url && Number.isInteger(clientPort));
    const options = { method: "POST", body: "synthetic", signal: AbortSignal.timeout(2500) };
    assert.deepEqual(await (await transport(url, options)).json(), {});
    verified = false;
    await assert.rejects(transport(url, options), /connection could not be verified/);
    assert.equal(requests, 1);
  } finally {
    fixture.closeAllConnections();
    await new Promise((done) => fixture.close(done));
  }
});

test("missing installation, port conflict and unresponsive endpoint leave processes alone", async () => {
  const missing = rig({ discover: () => undefined });
  await assert.rejects(missing.connect(), /Windows|not found/);
  assert.equal(missing.states.at(-1).phase, "missing");
  for (const kind of ["conflict", "unreachable"]) {
    const f = rig({ probe: async () => ({ kind }) });
    await assert.rejects(f.connect(), /incompatible|did not answer/);
    assert.equal(f.states.at(-1).phase, kind);
    assert.deepEqual(f.counts(), [0, 0, 0]);
  }
});

test("startup timeout stops the owned process, releases its lease, and limits retries", async () => {
  const f = rig({ probe: async () => ({ kind: "absent" }), delay: () => wait(10), startupMs: 25 });
  await assert.rejects(f.connect(), /did not become ready/);
  assert.deepEqual(f.counts(), [1, 1, 1]);
  await assert.rejects(f.connect(), /recently failed/);
  assert.deepEqual(f.counts(), [1, 1, 1]);
  f.clock(5_001);
  await assert.rejects(f.connect(), /did not become ready/);
  assert.deepEqual(f.counts(), [2, 2, 2]);
});

test("startup errors report only a safe diagnostic and exits recover on the next request", async () => {
  const bad = rig({ launch: () => { throw Error("private executable detail"); } });
  await assert.rejects(bad.connect(), /could not start/);
  assert.deepEqual(bad.counts(), [0, 0, 1]);

  const f = rig();
  await f.connect();
  f.exit();
  assert.equal(f.states.at(-1).phase, "failed");
  assert.deepEqual(f.counts(), [1, 0, 1]);
  await f.connect();
  await f.service.stop();
  assert.deepEqual(f.counts(), [2, 1, 2]);
});

test("aborting while the server starts stops only the owned process", async () => {
  const cancel = new AbortController();
  let probes = 0;
  const f = rig({ probe: async () => {
    if (++probes === 3) cancel.abort();
    return { kind: "absent" };
  } });
  await assert.rejects(f.connect(setup, true, cancel.signal), /cancelled/);
  assert.deepEqual(f.counts(), [1, 1, 1]);
});

test("a competing window waits for the lock holder's endpoint and never starts a duplicate", async () => {
  let probes = 0;
  const f = rig({
    acquire: async () => undefined,
    probe: async () => ++probes > 2 ? ready : { kind: "absent" },
  });
  assert.equal((await f.connect()).managed, undefined);
  assert.equal(f.states.at(-1).owned, false);
  assert.deepEqual(f.counts(), [0, 0, 0]);
});

test("the Windows coordination lease really is exclusive", { skip: process.platform !== "win32" }, async () => {
  const unique = "http://127.0.0.1:" + (20000 + (process.pid % 40000));
  const lease = await acquireOllamaLease(unique, "server");
  assert.equal(typeof lease, "function");
  try {
    assert.equal(await acquireOllamaLease(unique, "server"), undefined);
  } finally {
    lease();
  }
  const next = await acquireOllamaLease(unique, "server");
  assert.equal(typeof next, "function");
  next();
});

const json = (data, options) => Response.json(data, options);
test("Ollama probing requires both version and tags and distinguishes an empty store", async () => {
  const urls = [];
  const found = await probeOllama(endpoint, signal(), async (url, init) => {
    urls.push(url);
    assert.equal(init.redirect, "error");
    return url.endsWith("/version") ? json({ version: "0.40.21" }) : json({ models: [] });
  });
  assert.deepEqual(found, { kind: "ready", version: "0.40.21", models: [] });
  assert.deepEqual(urls, [base + "/api/version", base + "/api/tags"]);
  assert.deepEqual(await probeOllama(endpoint, signal(), async () => json({ version: "incompatible" })), { kind: "conflict" });
  assert.deepEqual(await probeOllama(endpoint, signal(), async (url) =>
    json(url.endsWith("/version") ? { version: "0.40.21" } : {})), { kind: "warming" });
  assert.deepEqual(await probeOllama(endpoint, signal(), async () => {
    throw Object.assign(Error(), { code: "ECONNREFUSED" });
  }), { kind: "absent" });
});

const model = "qwen2.5-coder:1.5b";
test("model download validates the registry tag and reports only numeric layer progress", async () => {
  const progress = [];
  const layer = { digest: "sha256:" + "a".repeat(64), total: 100 };
  const ndjson = [JSON.stringify({ ...layer, completed: 7, status: "untrusted status" }),
    JSON.stringify({ ...layer, completed: 100 }), JSON.stringify({ status: "success" })].join("\n");
  await pullOllamaModel(endpoint, model, signal(), (data) => progress.push(data), async (url, options) => {
    assert.equal(url, base + "/api/pull");
    assert.equal(options.redirect, "error");
    assert.deepEqual(JSON.parse(options.body), { model, stream: true });
    return new Response(ndjson);
  });
  assert.deepEqual(progress, [{ completed: 7, total: 100 }, { completed: 100, total: 100 }]);
  await assert.rejects(pullOllamaModel(endpoint, "remote.example:4", signal(), () => {},
    async () => assert.fail("Unexpected download")), /recommended/);
});

test("partial and verification failures are private and cancellation propagates to Ollama HTTP", async () => {
  for (const reply of [{ status: "downloading" }, { error: "sha does not match private path" }]) {
    await assert.rejects(pullOllamaModel(endpoint, model, signal(), () => {},
      async () => new Response(JSON.stringify(reply))), (error) => {
      assert.match(error.message, /before verifying|verification failure/);
      assert.doesNotMatch(error.message, /private/);
      return true;
    });
  }
  const cancel = new AbortController();
  const pending = pullOllamaModel(endpoint, model, cancel.signal, () => {}, async (_url, options) =>
    new Response(new ReadableStream({
      start(controller) {
        options.signal.addEventListener("abort", () => controller.error(Error("connection aborted")), { once: true });
      },
    })));
  cancel.abort();
  await assert.rejects(pending, /cancelled/);
});

test("removal uses the exact local tag and low-memory guidance puts small weights first", async () => {
  await removeOllamaModel(endpoint, model, signal(), async (url, options) => {
    assert.equal(url, base + "/api/delete");
    assert.equal(options.method, "DELETE");
    assert.deepEqual(JSON.parse(options.body), { model });
    return new Response(null, { status: 204 });
  });
  const low = ollamaHardware(3 * 2 ** 30, 2);
  assert.match(low.summary, /3.0 GiB available RAM · 2 logical CPUs.*CPU inference/);
  assert.equal(low.models[0].name, model);
  assert.match(low.models[0].memory, /slow/);
  assert.match(low.models[1].memory, /below/);
  assert.equal(low.models[2].size, "1.9 GB");
});

test("the real loopback transport frames the body of Ollama DELETE requests", async () => {
  let transaction;
  const server = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    transaction = { method: request.method, path: request.url, body: Buffer.concat(chunks).toString("utf8") };
    response.writeHead(204).end();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const endpoint = resolveEndpoint("local", "ollama", "http://127.0.0.1:" + server.address().port, "");
    await removeOllamaModel(endpoint, model, signal());
    assert.deepEqual(transaction, { method: "DELETE", path: "/api/delete", body: JSON.stringify({ model }) });
  } finally {
    server.closeAllConnections();
    const closed = once(server, "close");
    server.close();
    await closed;
  }
});

test("obsolete model folders fail with migration guidance and are never recreated", async () => {
  const f = rig();
  await assert.rejects(f.connect({ ...setup, models: join(tmpdir(), "sentinel-nonexistent-test-store") }),
    /Choose existing model folder/);
  assert.deepEqual(f.counts(), [0, 0, 1]);
});
