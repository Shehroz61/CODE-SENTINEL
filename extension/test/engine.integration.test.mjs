// End-to-end: the extension's own client against the packaged engine.
//
// Unlike the engine's pytest suite (in-process harness), this spawns a real
// `python -m sentinel_engine` process from the interpreter the extension would
// choose -- the project virtual environment -- and drives it over the real
// stdin/stdout pipes with `--workspace benchmark/corpus`.  It therefore covers
// the packaging claim (the engine is importable from that environment) and the
// JSON-RPC integration at the same time.
//
// Set SENTINEL_TEST_PYTHON to test a different interpreter.  When no venv and no
// override exist the tests skip with instructions, because nothing can be
// asserted without an installed engine.

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");
const clientBundle = path.join(repoRoot, "extension", "dist", "engineClient.mjs");
const findingsBundle = path.join(repoRoot, "extension", "dist", "findings.mjs");
const workspace = path.join(repoRoot, "benchmark", "corpus");

const python = [
  process.env.SENTINEL_TEST_PYTHON,
  path.join(repoRoot, ".sentinel", "venv", "Scripts", "python.exe"),
  path.join(repoRoot, ".sentinel", "venv", "bin", "python"),
].find((candidate) => candidate !== undefined && existsSync(candidate));

const skip = !existsSync(clientBundle)
  ? "dist/engineClient.mjs is missing: run `npm --prefix extension run build` first"
  : !existsSync(findingsBundle)
    ? "dist/findings.mjs is missing: run `npm --prefix extension run build` first"
    : python === undefined
      ? "no interpreter found: run scripts/setup.ps1, or set SENTINEL_TEST_PYTHON"
      : false;

let clientModule;
let findingsModule;

async function load() {
  if (clientModule === undefined) {
    clientModule = await import(pathToFileURL(clientBundle).href);
    findingsModule = await import(pathToFileURL(findingsBundle).href);
  }
  return clientModule;
}

function startClient(pythonPath = python) {
  const stderr = [];
  const client = new clientModule.EngineClient(pythonPath, workspace, (line) =>
    stderr.push(line)
  );
  return { client, stderr };
}

test("initialize completes and ping answers on the packaged engine", { skip }, async () => {
  await load();
  const { client, stderr } = startClient();
  try {
    const pong = await client.request("ping", {});
    assert.equal(pong.ok, true);
    assert.equal(typeof pong.framesRejected, "number");
    assert.equal(client.isRunning, true);
  } finally {
    await client.stop();
  }
  assert.equal(client.exitCode, 0, "graceful shutdown exits 0; stderr: " + stderr.join(" | "));
});

test("scan.file returns findings that pass the extension's schema guard", { skip }, async () => {
  await load();
  const { client, stderr } = startClient();
  try {
    const result = await client.request("scan.file", { path: "tasks/T01/app.py" });
    assert.equal(result.path, "tasks/T01/app.py");
    assert.equal(result.scanner.name, "bandit");
    assert.ok(Array.isArray(result.findings));
    assert.ok(
      result.findings.length > 0,
      "T01 has intentional SQL-injection patterns; stderr: " + stderr.join(" | ")
    );

    const parsed = findingsModule.parseFindings(result.findings);
    assert.equal(parsed.rejected, 0);
    assert.equal(parsed.findings.length, result.findings.length);
    for (const finding of parsed.findings) {
      assert.equal(finding.path, "tasks/T01/app.py");
      assert.ok(finding.line >= 1);
    }
  } finally {
    await client.stop();
  }
});

test("protocol errors arrive as EngineError with the documented codes", { skip }, async () => {
  await load();
  const { client } = startClient();
  try {
    await assert.rejects(
      client.request("scan.file", { path: "README.md" }),
      (error) => error.name === "EngineError" && error.code === -32012
    );
    await assert.rejects(
      client.request("scan.file", { path: "../../outside.py" }),
      (error) => error.name === "EngineError" && error.code === -32010
    );
    // debug.* is test-only and absent from a production build.
    await assert.rejects(
      client.request("debug.echo", { text: "hi" }),
      (error) => error.name === "EngineError" && error.code === -32601
    );
    // The engine survived every rejected request.
    const pong = await client.request("ping", {});
    assert.equal(pong.ok, true);
  } finally {
    await client.stop();
  }
});

test("a missing interpreter surfaces as a startup error naming the command", { skip }, async () => {
  await load();
  const missing = path.join(os.tmpdir(), "sentinel-no-such-python", "python.exe");
  const { client } = startClient(missing);
  await assert.rejects(client.request("ping", {}), (error) => {
    assert.equal(error.name, "EngineStartupError");
    assert.match(error.message, /could not be started/);
    assert.ok(error.message.includes("sentinel_engine --workspace"));
    return true;
  });
  await client.stop();
});

test("cancellation via stop() aborts the in-flight scan and exits 0", { skip }, async () => {
  await load();
  const { client } = startClient();
  const scan = client.request("scan.file", { path: "tasks/T01/app.py" });
  // Attach the rejection handler before stopping, so the expected rejection is
  // observed rather than surfacing as an unhandled one.
  const rejected = assert.rejects(scan, /engine (exited|client was closed)|closed/);
  await client.stop();
  await rejected;
  assert.equal(client.isRunning, false);
  assert.equal(client.exitCode, 0);
});

test("stop() is idempotent and leaves no process behind", { skip }, async () => {
  await load();
  const { client } = startClient();
  await client.request("ping", {});
  await client.stop();
  await client.stop();
  assert.equal(client.isRunning, false);
  assert.equal(client.exitCode, 0);
  await assert.rejects(client.request("ping", {}), /closed/);
});
