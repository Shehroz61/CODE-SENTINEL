// Client framing: `Content-Length` must be a UTF-8 byte count.
//
// Audit defect: `encodeFrame` used the JavaScript string length, so a request
// carrying a non-ASCII path (a workspace directory called `proyectos`, a file
// called `módulo.py`) understated the frame and desynchronised the engine.
//
// The two directions are deliberately asymmetric, and these tests state the
// asymmetry rather than papering over it:
//
// * `encodeFrame` sends a *request*, and a request may carry a non-ASCII path,
//   so its `Content-Length` must be the UTF-8 **byte** count of the body;
// * `FrameDecoder` decodes *replies*, and the engine escapes non-ASCII text
//   (`ensure_ascii=True`), so a reply body is pure ASCII and slicing it by
//   character index is exact.
//
// A non-ASCII request therefore has no encoder-to-decoder round-trip test: the
// decoder is not designed to consume one, and asserting it would either encode a
// broken contract as a requirement or need the client decoder redesigned (out of
// scope).  What is asserted instead is the property that matters: the declared
// length is the byte count of the body it declares, and it is provably not the
// character count of the same payload.
//
// Like findings.test.mjs, this imports the bundled pure module (dist/framing.mjs)
// and skips with an explanation when the bundle has not been built.

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const bundlePath = path.join(here, "..", "dist", "framing.mjs");

const bundleMissing = existsSync(bundlePath)
  ? false
  : "dist/framing.mjs is missing: run `npm run build` first";

let framing;

async function load() {
  if (framing === undefined) {
    framing = await import(pathToFileURL(bundlePath).href);
  }
  return framing;
}

function bodyOf(frame) {
  return frame.slice(frame.indexOf("\r\n\r\n") + 4);
}

function declaredLength(frame) {
  const end = frame.indexOf("\r\n\r\n");
  const header = frame.slice(0, end);
  assert.equal(header.startsWith("Content-Length: "), true);
  return Number.parseInt(header.slice("Content-Length: ".length), 10);
}

test("a non-ASCII path is declared by its UTF-8 byte length", { skip: bundleMissing }, async () => {
  const { encodeFrame } = await load();
  const requestPath = "proyectos/añadir/módulo.py";
  const payload = {
    jsonrpc: "2.0",
    id: 1,
    method: "scan.file",
    params: { path: requestPath },
  };

  const frame = encodeFrame(payload);
  const body = bodyOf(frame);

  // 1 + 3: the header declares the UTF-8 byte length of the body it carries.
  assert.equal(declaredLength(frame), Buffer.byteLength(body, "utf8"));
  assert.equal(declaredLength(frame), Buffer.from(body, "utf8").length);

  // 4: the two counts genuinely differ for this payload, so the old
  // `body.length` implementation is provably wrong rather than merely untested.
  assert.notEqual(declaredLength(frame), body.length);
  assert.equal(body.length < declaredLength(frame), true);

  // The body itself is still the request, unchanged.
  assert.deepEqual(JSON.parse(body), payload);
});

test("an ASCII reply frame is sliced by character count", { skip: bundleMissing }, async () => {
  const { FrameDecoder } = await load();
  // The engine escapes non-ASCII (`ensure_ascii=True`), so a reply body is ASCII
  // and its byte count equals its character count.  That is the invariant the
  // decoder is allowed to rely on.
  const body = JSON.stringify({ message: "añadir" }).replace(
    /[\u007f-\uffff]/g,
    (character) => "\\u" + character.charCodeAt(0).toString(16).padStart(4, "0")
  );
  assert.equal(Buffer.byteLength(body, "utf8"), body.length, "the fixture must be ASCII");

  const frame = "Content-Length: " + body.length + "\r\n\r\n" + body;

  const decoder = new FrameDecoder();
  assert.deepEqual(decoder.push(frame.slice(0, 5)), []);
  assert.deepEqual(decoder.push(frame.slice(5)), [{ message: "añadir" }]);
});
