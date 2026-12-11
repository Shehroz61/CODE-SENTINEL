import assert from "node:assert/strict";
import test from "node:test";
import { buildDependencySbom, collectDependencies, parseDependencyManifest } from "../dist/dependencyInventory.mjs";

const path = "requirements.txt";
const declared = { name: "example", version: "1.2", line: 1, optional: false, conditional: false };
const snapshot = { path, sha256: "a".repeat(64), omitted: 1, advisoryCoverage: "partial",
  declarations: [declared, { ...declared, name: "unresolved", version: null, line: 3, conditional: true }],
  audited: [{ name: "example", version: "1.2", complete: true, ids: ["PYSEC-2024-42"] }],
};

test("inventory accepts only bounded declarations and advisory evidence bound to a declared version", () => {
  assert.deepEqual(parseDependencyManifest(snapshot, path), snapshot);
  for (const fields of [
    { path: "../requirements.txt" }, { declarations: [{ ...declared, version: "https://example.invalid/" }] },
    { declarations: [{ ...declared, name: "bad/private" }] },
    { advisoryCoverage: "disabled" }, { audited: [{ ...snapshot.audited[0], version: "2.0" }] },
    { audited: [{ ...snapshot.audited[0], ids: ["unvalidated-url"] }] },
  ]) assert.equal(parseDependencyManifest({ ...snapshot, ...fields }, path), null);
});

test("CycloneDX export merges observed declarations and leaves unresolved versions and relationships unasserted", () => {
  const duplicate = { ...snapshot, path: "pyproject.toml", declarations: [{ ...declared, line: null }], audited: [], omitted: 0 };
  const inventory = collectDependencies([snapshot, duplicate], 3, false);
  assert.equal(inventory.summary.unread, 1);
  assert.equal(inventory.summary.pinned, 1);
  assert.equal(inventory.summary.unresolved, 1);
  assert.equal(inventory.summary.checked, 1);
  assert.equal(inventory.summary.limited, true);
  const sbom = buildDependencySbom(inventory, "Fixture", "00000000-0000-4000-8000-000000000001", "2026-12-11T00:00:00.000Z");
  assert.equal(sbom.bomFormat, "CycloneDX");
  assert.equal(sbom.specVersion, "1.6");
  assert.equal(sbom.components[0].purl, "pkg:pypi/example@1.2");
  assert.equal(sbom.components[0].properties.filter(({ name }) => name === "codesentinel:declared-in").length, 2);
  assert.equal(sbom.components[1].version, undefined);
  assert.equal(sbom.components[1].purl, undefined);
  assert.equal(sbom.dependencies, undefined);
  assert.deepEqual(sbom.compositions, [{ aggregate: "incomplete", assemblies: ["project"] }]);
  assert.deepEqual(sbom.vulnerabilities[0].affects, [{ ref: sbom.components[0]["bom-ref"] }]);
  assert.doesNotMatch(JSON.stringify(sbom), /"sha256"|"private"/);
});
