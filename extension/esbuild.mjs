// Bundling for the CODE SENTINEL extension.
//
// Entry points:
//   * src/extension.ts    -> dist/extension.js     (CommonJS, loaded by VS Code,
//     with `vscode` left external because the host provides it)
//   * src/findings.ts     -> dist/findings.mjs     (ESM, no `vscode` import, so
//     `node --test test` can exercise the canonical-schema guard without a
//     VS Code extension host)
//   * src/framing.ts      -> dist/framing.mjs      (ESM, same reason: the client
//     `Content-Length` byte count is testable without an extension host)
//   * src/interpreter.ts  -> dist/interpreter.mjs  (ESM: interpreter discovery is
//     testable against real directories)
//   * src/engineClient.ts -> dist/engineClient.mjs (ESM: the integration test
//     spawns the real engine through the same client the extension uses)
//   * src/findingModel.ts, src/projectScan.ts, src/health.ts,
//     src/webviewMessages.ts, src/remediation.ts -> dist/*.mjs (ESM: the M7
//     pure modules are unit-tested without an extension host)
//   * src/diagnosticModel.ts -> dist/diagnosticModel.mjs (ESM: range conversion,
//     clamping and theme-aware decoration data are tested without a host)
//   * src/selectionHighlight.ts -> dist/selectionHighlight.mjs (ESM: the stale
//     highlight clear paths are tested with plain fakes)
//   * src/webview/main.ts -> dist/webview.js (browser IIFE loaded by the
//     workspace webview under a nonce-based CSP)
//
// No dependency is added here: esbuild comes from devDependencies and is pinned
// in docs/dependencies.md.

import { build } from "esbuild";

const shared = {
  bundle: true,
  sourcemap: false,
  minify: false,
  logLevel: "info",
  target: ["node20"],
};

await build({
  ...shared,
  entryPoints: ["src/extension.ts"],
  outfile: "dist/extension.js",
  platform: "node",
  format: "cjs",
  external: ["vscode"],
});

for (const [entry, outfile] of [
  ["src/findings.ts", "dist/findings.mjs"],
  ["src/framing.ts", "dist/framing.mjs"],
  ["src/interpreter.ts", "dist/interpreter.mjs"],
  ["src/engineClient.ts", "dist/engineClient.mjs"],
  ["src/findingModel.ts", "dist/findingModel.mjs"],
  ["src/projectScan.ts", "dist/projectScan.mjs"],
  ["src/health.ts", "dist/health.mjs"],
  ["src/webviewMessages.ts", "dist/webviewMessages.mjs"],
  ["src/remediation.ts", "dist/remediation.mjs"],
  ["src/diagnosticModel.ts", "dist/diagnosticModel.mjs"],
  ["src/selectionHighlight.ts", "dist/selectionHighlight.mjs"],
  ["src/fixModel.ts", "dist/fixModel.mjs"],
  ["src/fixSimulation.ts", "dist/fixSimulation.mjs"],
  ["src/recovery.ts", "dist/recovery.mjs"],
  ["src/guardedPersistence.ts", "dist/guardedPersistence.mjs"],
  ["src/aiProvider.ts", "dist/aiProvider.mjs"],
  ["src/ollamaLifecycle.ts", "dist/ollamaLifecycle.mjs"],
  ["src/aiFix.ts", "dist/aiFix.mjs"],
  ["src/aiScan.ts", "dist/aiScan.mjs"],
  ["src/aiEvidence.ts", "dist/aiEvidence.mjs"],
  ["src/report.ts", "dist/report.mjs"],
  ["src/receipt.ts", "dist/receipt.mjs"],
  ["src/impactModel.ts", "dist/impactModel.mjs"],
  ["src/dependencyInventory.ts", "dist/dependencyInventory.mjs"],
]) {
  await build({
    ...shared,
    entryPoints: [entry],
    outfile,
    platform: "node",
    format: "esm",
  });
}

// The webview client is a browser bundle: no Node built-ins, no `vscode`.  It
// shares the pure model modules with the extension, so filtering and grouping
// are the same code the tests exercise.
await build({
  ...shared,
  entryPoints: ["src/webview/main.ts"],
  outfile: "dist/webview.js",
  platform: "browser",
  format: "iife",
  target: ["es2022"],
});
