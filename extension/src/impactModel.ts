import { isWorkspaceRelativePath } from "./findingModel";
import type { ChangeImpactResult } from "./types";

export const IMPACT_FILE_LIMIT = 48;
export const IMPACT_EDGE_LIMIT = 30;
export const IMPACT_CALLER_LIMIT = 4;

export function impactPath(value: unknown): value is string {
  return typeof value === "string" && value.length <= 1024 && !/[:\u0000-\u001f\u007f]/.test(value) &&
    isWorkspaceRelativePath(value) && value.toLowerCase().endsWith(".py");
}

function integer(value: unknown, min: number, max: number): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= min && value <= max;
}

export function parseChangeImpact(value: unknown, target: string, candidates: readonly string[]): ChangeImpactResult | null {
  if (!value || typeof value !== "object") return null;
  const { path, relationships, filesInspected, filesSkipped, limited } = value as Record<string, unknown>;
  if (path !== target || !impactPath(path) || !Array.isArray(relationships) || relationships.length > IMPACT_EDGE_LIMIT ||
      !integer(filesInspected, 0, candidates.length) || !integer(filesSkipped, 0, candidates.length - filesInspected) ||
      typeof limited !== "boolean") return null;
  const files = new Set(candidates);
  const edges: ChangeImpactResult["relationships"] = [];
  for (const entry of relationships) {
    if (!entry || typeof entry !== "object") return null;
    const { path: source, imports, line, hops, callers } = entry as Record<string, unknown>;
    if (!impactPath(source) || source === path || !files.has(source) || !impactPath(imports) || source === imports ||
        (imports !== path && !files.has(imports)) || !integer(line, 1, 131_072) || !integer(hops, 1, 3) ||
        !Array.isArray(callers) || callers.length > IMPACT_CALLER_LIMIT) return null;
    const sites: typeof edges[number]["callers"] = [];
    for (const caller of callers) {
      if (!caller || typeof caller !== "object") return null;
      const site = caller as Record<string, unknown>;
      if (typeof site.function !== "string" || !/^[\p{ID_Start}_][\p{ID_Continue}_]{0,95}$/u.test(site.function) ||
          !integer(site.line, 1, 131_072)) return null;
      sites.push({ function: site.function, line: site.line });
    }
    edges.push({ path: source, imports, line, hops, callers: sites });
  }
  return { path, relationships: edges, filesInspected, filesSkipped, limited };
}
