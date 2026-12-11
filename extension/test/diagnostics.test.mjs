// M7 editor diagnostics: severity mapping, position conversion, range
// construction and stale-highlight cleanup.  Imports the built ESM bundles
// (dist/diagnosticModel.mjs, dist/selectionHighlight.mjs), so `npm run build`
// must run first.  When the bundles are absent the tests skip honestly.

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const modelPath = path.join(here, "..", "dist", "diagnosticModel.mjs");
const highlightPath = path.join(here, "..", "dist", "selectionHighlight.mjs");
const missing =
  existsSync(modelPath) && existsSync(highlightPath)
    ? false
    : "dist bundles are missing: run `npm run build` first";

let modules;

async function load() {
  if (modules === undefined) {
    modules = {
      ...(await import(pathToFileURL(modelPath).href)),
      ...(await import(pathToFileURL(highlightPath).href)),
    };
  }
  return modules;
}

function finding(overrides = {}) {
  return {
    path: "tasks/T01/app.py",
    ruleId: "B608",
    ruleName: "hardcoded_sql_expressions",
    severity: "medium",
    confidence: "medium",
    cwe: 89,
    message: "Possible SQL injection vector through string-based query construction.",
    line: 4,
    col: 4,
    lineRange: [4],
    ...overrides,
  };
}

// Line 4 (1-based) of a representative source file.
const SOURCE = [
  '"""docstring"""',
  "",
  "def find_user(connection, name):",
  '    query = "SELECT id FROM users WHERE name = \'%s\'" % name',
  "    return connection.execute(query)",
];
const LINE4 = SOURCE[3];

test("severity follows the frozen M0 mapping", { skip: missing }, async () => {
  const { diagnosticKindOf } = await load();
  assert.equal(diagnosticKindOf("high"), "error");
  assert.equal(diagnosticKindOf("medium"), "warning");
  assert.equal(diagnosticKindOf("low"), "information");
  // The M0 contract already maps the engine's `undefined` severity to
  // Information (docs/03-ui-spec.md §3), so it does not become Hint.
  assert.equal(diagnosticKindOf("undefined"), "information");
});

test("engine positions convert to zero-based VS Code positions", { skip: missing }, async () => {
  const { computeDiagnosticRange } = await load();
  const range = computeDiagnosticRange(finding({ line: 4, col: 4 }), SOURCE);
  assert.equal(range.start.line, 3, "line 4 is zero-based line 3");
  assert.equal(range.start.character, 4, "col 4 is zero-based character 4");
  assert.equal(range.end.line, 3);
  assert.ok(range.end.character > range.start.character);
});

test("a reported column underlines from the column to the line end", { skip: missing }, async () => {
  const { computeDiagnosticRange } = await load();
  const range = computeDiagnosticRange(finding({ line: 4, col: 4 }), SOURCE);
  assert.equal(range.start.character, 4);
  assert.equal(range.end.character, LINE4.replace(/\s+$/, "").length);
  // It is not the old one-character range.
  assert.ok(range.end.character - range.start.character > 1);
});

test("CPython UTF-8 byte columns convert to UTF-16 character indexes", { skip: missing }, async () => {
  const { columnFromByteOffset, computeDiagnosticRange } = await load();
  // "é" is two UTF-8 bytes but one UTF-16 code unit.
  assert.equal(columnFromByteOffset("é = 1", 0), 0);
  assert.equal(columnFromByteOffset("é = 1", 2), 1);
  assert.equal(columnFromByteOffset("aé", 2), 1, "an offset inside é snaps to its start");
  assert.equal(columnFromByteOffset("aé", 3), 2);
  assert.equal(columnFromByteOffset("plain", 99), 5, "past the end clamps to the line length");

  // Line "é = 1": é occupies bytes 0-1, so byte offset 2 is character 1.
  const range = computeDiagnosticRange(
    finding({ line: 1, col: 2, lineRange: [1] }),
    ["é = 1"]
  );
  assert.equal(range.start.character, 1);
});

test("a line-only finding gets an honest whole-line range", { skip: missing }, async () => {
  const { computeDiagnosticRange } = await load();
  const range = computeDiagnosticRange(finding({ line: 4, col: null }), SOURCE);
  assert.equal(range.start.line, 3);
  assert.equal(range.start.character, 0);
  assert.equal(range.end.line, 3);
  assert.equal(range.end.character, LINE4.length);

  // Without document text a line-only finding still covers the line.
  const unknown = computeDiagnosticRange(finding({ line: 4, col: null }), null);
  assert.deepEqual(unknown.start, { line: 3, character: 0 });
  assert.deepEqual(unknown.end, { line: 4, character: 0 });
});

test("missing and invalid positions are handled without changing the finding", { skip: missing }, async () => {
  const { computeDiagnosticRange } = await load();
  const invalid = finding({ line: 0, col: -1 });
  const range = computeDiagnosticRange(invalid, SOURCE);
  assert.equal(range.start.line, 0);
  assert.equal(range.start.character, 0);
  assert.equal(invalid.line, 0, "the finding itself is untouched");
  assert.equal(invalid.col, -1, "the finding itself is untouched");

  const fractional = computeDiagnosticRange(finding({ line: 2, col: 1.5 }), SOURCE);
  assert.equal(fractional.start.line, 1);
  assert.equal(fractional.start.character, 0);
});

test("a multiline range covers every reported line", { skip: missing }, async () => {
  const { computeDiagnosticRange } = await load();
  const range = computeDiagnosticRange(
    finding({ line: 3, col: 4, lineRange: [3, 4, 5] }),
    SOURCE
  );
  assert.equal(range.start.line, 2);
  assert.equal(range.end.line, 4, "ends on the last reported line, zero-based");
  assert.equal(range.end.character, SOURCE[4].replace(/\s+$/, "").length);
});

test("ranges are clamped to the document boundaries", { skip: missing }, async () => {
  const { computeDiagnosticRange } = await load();
  const pastEnd = computeDiagnosticRange(
    finding({ line: 99, col: 500, lineRange: [120] }),
    SOURCE
  );
  assert.equal(pastEnd.start.line, SOURCE.length - 1);
  assert.equal(pastEnd.start.character, SOURCE[4].length);
  assert.equal(pastEnd.end.line, SOURCE.length - 1);

  const emptyDocument = computeDiagnosticRange(finding({ line: 1, col: 0 }), [""]);
  assert.deepEqual(emptyDocument.start, { line: 0, character: 0 });
  assert.deepEqual(emptyDocument.end, { line: 0, character: 0 });
  assert.ok(emptyDocument.end.character >= emptyDocument.start.character);
});

test("selected-finding decoration uses theme colours only", { skip: missing }, async () => {
  const { SELECTED_FINDING_DECORATION } = await load();
  assert.equal(
    SELECTED_FINDING_DECORATION.backgroundColor.themeColor,
    "editor.findMatchHighlightBackground"
  );
  assert.equal(
    SELECTED_FINDING_DECORATION.overviewRulerColor.themeColor,
    "editorOverviewRuler.findMatchForeground"
  );
  const serialized = JSON.stringify(SELECTED_FINDING_DECORATION);
  assert.doesNotMatch(serialized, /#[0-9a-f]{3,8}/i, "no hardcoded colour");
  assert.equal(SELECTED_FINDING_DECORATION.borderRadius, "3px");
});

test("selection highlights are cleared on rescan, edit, tab change and clear", { skip: missing }, async () => {
  const { SelectionHighlights } = await load();
  const paintCalls = [];
  const tracker = new SelectionHighlights({
    uriOf: (editor) => editor.uri,
    paint: (editor, range) => paintCalls.push([editor.uri, range]),
  });

  const editorA = { uri: "file:///a.py" };
  const editorB = { uri: "file:///b.py" };

  tracker.show(editorA, { start: 3, end: 9 });
  assert.deepEqual(tracker.activeUri, "file:///a.py");
  assert.deepEqual(paintCalls.at(-1), ["file:///a.py", { start: 3, end: 9 }]);

  // A document edit makes the stored range stale.
  tracker.handleDocumentChange("file:///a.py");
  assert.equal(tracker.activeUri, undefined);
  assert.deepEqual(paintCalls.at(-1), ["file:///a.py", null]);

  // Moving to another editor clears the old highlight.
  tracker.show(editorA, { start: 1, end: 2 });
  tracker.handleActiveEditorChange(editorB);
  assert.equal(tracker.activeUri, undefined);
  assert.deepEqual(paintCalls.at(-1), ["file:///a.py", null]);

  // Staying in the same document does not clear it.
  tracker.show(editorA, { start: 1, end: 2 });
  const before = paintCalls.length;
  tracker.handleActiveEditorChange(editorA);
  assert.equal(paintCalls.length, before);
  assert.equal(tracker.activeUri, "file:///a.py");

  // A rescan calls clear() explicitly; repeat calls are safe.
  tracker.clear();
  tracker.clear();
  assert.equal(tracker.activeUri, undefined);
  assert.deepEqual(paintCalls.at(-1), ["file:///a.py", null]);
});

test("navigation and the diagnostic use the same clamped range", { skip: missing }, async () => {
  const { computeDiagnosticRange } = await load();
  const target = finding({ line: 17, col: 8, lineRange: [17] });
  const lines = Array.from({ length: 20 }, () => "x".repeat(40));
  const diagnostic = computeDiagnosticRange(target, lines);
  const navigation = computeDiagnosticRange(target, lines);
  assert.deepEqual(navigation, diagnostic);
  // The cursor belongs on the finding's first character.
  assert.deepEqual(navigation.start, { line: 16, character: 8 });
});
