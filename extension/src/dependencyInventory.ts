import { isWorkspaceRelativePath } from "./findingModel";
import type { DependencyInventorySummary, DependencyManifestInventory } from "./types";

const PACKAGE = /^(?:[a-z0-9][a-z0-9-]{0,126})?[a-z0-9]$/;
const VERSION = /^(?:\d+!)?\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$/i;
const ADVISORY = /^(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]+|PYSEC-\d{4}-\d+|OSV-[a-zA-Z0-9-]+)$/;
const outcomeNames = new Set(["complete", "partial", "failed", "unavailable", "disabled", "not-applicable"]);
const COMPONENT_LIMIT = 2_000;

export function isDependencyManifest(path: string): boolean {
  return /^(?:pyproject\.toml|pylock(?:\.[a-z0-9_-]+)?\.toml|requirements(?:[._-][\w.-]+)?\.txt)$/i.test(path.split("/").at(-1) ?? "");
}

function packageName(value: unknown): value is string { return typeof value === "string" && PACKAGE.test(value); }
function exactVersion(value: unknown): value is string {
  return typeof value === "string" && value.length <= 128 && VERSION.test(value);
}

export function parseDependencyManifest(value: unknown, expectedPath: string): DependencyManifestInventory | null {
  if (!value || typeof value !== "object" || !isDependencyManifest(expectedPath) || !isWorkspaceRelativePath(expectedPath) ||
      expectedPath.length > 1024 || /[:\x00-\x1f\x7f]/.test(expectedPath)) return null;
  const { path, sha256, declarations, omitted, advisoryCoverage, audited } = value as Record<string, unknown>;
  if (path !== expectedPath || (sha256 !== null && (typeof sha256 !== "string" || !/^[a-f0-9]{64}$/.test(sha256))) ||
      !Array.isArray(declarations) || declarations.length > 512 || !Array.isArray(audited) || audited.length > 512 ||
      typeof omitted !== "number" || !Number.isSafeInteger(omitted) || omitted < 0 || omitted > 524_288 ||
      typeof advisoryCoverage !== "string" || !outcomeNames.has(advisoryCoverage) ||
      (sha256 === null && (declarations.length > 0 || audited.length > 0))) return null;

  const entries: DependencyManifestInventory["declarations"] = [];
  for (const item of declarations) {
    if (!item || typeof item !== "object") return null;
    const { name, version, line, optional, conditional } = item as Record<string, unknown>;
    if (!packageName(name) || (version !== null && !exactVersion(version)) || typeof optional !== "boolean" ||
        typeof conditional !== "boolean" || (line !== null && (typeof line !== "number" || !Number.isSafeInteger(line) ||
          line < 1 || line > 524_288))) return null;
    entries.push({ name, version, line, optional, conditional });
  }
  const declared = new Set(entries.filter(({ version }) => version !== null).map(({ name, version }) => name + "@" + version));
  const observed: DependencyManifestInventory["audited"] = [];
  for (const item of audited) {
    if (!item || typeof item !== "object") return null;
    const { name, version, complete, ids } = item as Record<string, unknown>;
    if (!packageName(name) || !exactVersion(version) || !declared.has(name + "@" + version) || typeof complete !== "boolean" ||
        !Array.isArray(ids) || ids.length > 32 || ids.some((id) => typeof id !== "string" || id.length > 64 || !ADVISORY.test(id))) return null;
    observed.push({ name, version, complete, ids: [...new Set(ids)] });
  }
  if (observed.length && advisoryCoverage !== "complete" && advisoryCoverage !== "partial") return null;
  return { path, sha256, declarations: entries, omitted,
    advisoryCoverage: advisoryCoverage as DependencyManifestInventory["advisoryCoverage"], audited: observed };
}

export function collectDependencies(manifests: readonly DependencyManifestInventory[], expected: number, limited: boolean) {
  const groups = new Map<string, {
    name: string; version: string | null; locations: Set<string>; optional: boolean; conditional: boolean; checked: boolean; ids: Set<string>;
  }>();
  const key = (name: string, version: string | null) => name + "@" + (version ?? "");
  let capped = false;
  for (const manifest of manifests) {
    for (const entry of manifest.declarations) {
      const identity = key(entry.name, entry.version);
      let group = groups.get(identity);
      if (!group) {
        if (groups.size >= COMPONENT_LIMIT) { capped = true; continue; }
        group = { name: entry.name, version: entry.version, locations: new Set(), optional: true, conditional: false, checked: false, ids: new Set() };
        groups.set(identity, group);
      }
      const location = manifest.path + (entry.line === null ? "" : ":" + entry.line);
      if (group.locations.size < 32 || group.locations.has(location)) group.locations.add(location);
      else capped = true;
      group.optional &&= entry.optional;
      group.conditional ||= entry.conditional;
    }
    for (const entry of manifest.audited) {
      const group = groups.get(key(entry.name, entry.version));
      if (!group) continue;
      group.checked ||= entry.complete;
      for (const id of entry.ids) {
        if (group.ids.size < 32 || group.ids.has(id)) group.ids.add(id);
        else capped = true;
      }
    }
  }
  const components = [...groups.entries()].sort(([a], [b]) => a.localeCompare(b));
  const pinned = components.filter(([, item]) => item.version !== null).length;
  const unread = Math.max(expected - manifests.filter(({ sha256 }) => sha256 !== null).length, 0);
  const omitted = manifests.reduce((count, manifest) => count + manifest.omitted, 0);
  const advisoryCoverage: DependencyInventorySummary["advisoryCoverage"] = {};
  for (const { advisoryCoverage: status } of manifests) advisoryCoverage[status] = (advisoryCoverage[status] ?? 0) + 1;
  const summary: DependencyInventorySummary = {
    manifests: expected, unread, omitted, pinned, unresolved: components.length - pinned,
    checked: components.filter(([, item]) => item.checked).length,
    advisories: new Set(components.flatMap(([, item]) => [...item.ids])).size,
    advisoryCoverage,
    limited: limited || capped || unread > 0 || omitted > 0,
    preview: components.slice(0, 12).map(([, { name, version, checked, ids }]) => ({ name, version, checked, advisories: ids.size })),
  };
  return { components, summary };
}

export function buildDependencySbom(inventory: ReturnType<typeof collectDependencies>, name: string, uuid: string, timestamp: string) {
  const { components, summary } = inventory;
  const property = (field: string, value: number | string) => ({ name: "codesentinel:" + field, value: String(value) });
  const affected = new Map<string, Array<{ ref: string }>>();
  const libraries = components.map(([, item], index) => {
    const ref = "library-" + (index + 1);
    for (const id of item.ids) {
      const refs = affected.get(id) ?? [];
      refs.push({ ref });
      affected.set(id, refs);
    }
    return {
      type: "library", "bom-ref": ref, name: item.name,
      ...(item.version === null ? {} : { version: item.version, purl: "pkg:pypi/" + item.name + "@" + encodeURIComponent(item.version) }),
      ...(item.optional ? { scope: "optional" } : {}),
      properties: [
        ...[...item.locations].sort().map((location) => property("declared-in", location)),
        property("version-evidence", item.version === null ? "unresolved" : "exact declaration"),
        property("advisory-coverage", item.checked ? "checked" : item.ids.size ? "partial" : "unconfirmed"),
        ...(item.conditional ? [property("markers", "unevaluated")] : []),
      ],
    };
  });
  return {
    $schema: "https://cyclonedx.org/schema/bom-1.6.schema.json", bomFormat: "CycloneDX", specVersion: "1.6", version: 1,
    serialNumber: "urn:uuid:" + uuid,
    metadata: {
      timestamp, component: { type: "application", "bom-ref": "project", name },
      properties: [property("scope", "declared Python dependencies only"), property("manifests", summary.manifests),
        property("unread-manifests", summary.unread), property("omitted-declarations", summary.omitted),
        property("inventory-coverage", summary.limited ? "limited declared inventory" : "observed supported manifests"),
        property("advisory-checked-components", summary.checked),
        ...Object.entries(summary.advisoryCoverage ?? {}).map(([status, count]) => property("advisory-manifests-" + status, count))],
    },
    components: libraries,
    // Direct declarations do not establish installed or transitive relationships.
    compositions: [{ aggregate: "incomplete", assemblies: ["project"] }],
    ...(affected.size ? { vulnerabilities: [...affected].sort(([a], [b]) => a.localeCompare(b)).map(([id, refs]) => ({
      id, source: { name: "PyPI advisory data" }, affects: refs,
    })) } : {}),
  };
}
