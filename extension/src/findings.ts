/**
 * The runtime half of the canonical finding schema (REC-04).
 *
 * This module is deliberately free of any `vscode` import, so it can be tested
 * with plain `node --test` against the engine's recorded output.  Its field list
 * mirrors `engine/src/sentinel_engine/findings.py` and
 * `docs/02-architecture.md` section 6.
 *
 * Rules: every key is always present; an unknown value is `null`; an element
 * that does not match is *skipped and counted*, never guessed at.
 */

import type { Finding, Severity } from "./types";

export const FINDING_FIELDS = [
  "path",
  "ruleId",
  "ruleName",
  "severity",
  "confidence",
  "cwe",
  "message",
  "line",
  "col",
  "lineRange",
] as const;

const SEVERITIES: readonly string[] = ["low", "medium", "high", "undefined"];

export interface ParsedFindings {
  findings: Finding[];
  rejected: number;
}

function isPlainObject(value: unknown): value is { [key: string]: unknown } {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasExactlySchemaKeys(value: { [key: string]: unknown }): boolean {
  const keys = Object.keys(value);
  if (keys.length !== FINDING_FIELDS.length) {
    return false;
  }
  return FINDING_FIELDS.every((field) => keys.indexOf(field) >= 0);
}

function isSeverity(value: unknown): value is Severity {
  return typeof value === "string" && SEVERITIES.indexOf(value) >= 0;
}

/**
 * `null` means "unknown" and is always allowed.  A number must be an integer
 * and at least `minimum`, which is what makes the two null rules enforceable:
 * `col` is 0-based, so 0 is a real column (Bandit's `-1` sentinel must have been
 * mapped to `null` by the engine), and `cwe` starts at 1, so 0 means "unset".
 */
function isIntegerOrNull(value: unknown, minimum: number): value is number | null {
  if (value === null) {
    return true;
  }
  return (
    typeof value === "number" && Number.isInteger(value) && value >= minimum
  );
}

export function isValidFinding(value: unknown): value is Finding {
  if (!isPlainObject(value)) {
    return false;
  }
  if (!hasExactlySchemaKeys(value)) {
    return false;
  }

  const { path, ruleId, ruleName, message, line, lineRange } = value;

  if (typeof path !== "string" || path === "") {
    return false;
  }
  if (typeof ruleId !== "string" || ruleId === "") {
    return false;
  }
  if (typeof ruleName !== "string") {
    return false;
  }
  if (!isSeverity(value["severity"]) || !isSeverity(value["confidence"])) {
    return false;
  }
  if (!isIntegerOrNull(value["cwe"], 1) || !isIntegerOrNull(value["col"], 0)) {
    return false;
  }
  if (typeof message !== "string" || message === "") {
    return false;
  }
  if (typeof line !== "number" || !Number.isInteger(line) || line < 1) {
    return false;
  }
  if (!Array.isArray(lineRange)) {
    return false;
  }
  return lineRange.every(
    (entry) => typeof entry === "number" && Number.isInteger(entry) && entry >= 1
  );
}

export function parseFindings(value: unknown): ParsedFindings {
  if (!Array.isArray(value)) {
    throw new Error("findings must be an array");
  }

  const findings: Finding[] = [];
  let rejected = 0;

  for (const entry of value) {
    if (isValidFinding(entry)) {
      findings.push(entry);
    } else {
      rejected += 1;
    }
  }

  return { findings, rejected };
}

/** Older Bandit-only wheels can include source literals in their messages. */
export function parseScanFindings(result: { findings: unknown; scanners?: unknown }): ParsedFindings {
  const parsed = parseFindings(result.findings);
  if (Array.isArray(result.scanners)) {
    return parsed;
  }
  return {
    rejected: parsed.rejected,
    findings: parsed.findings.map((finding) => ({
      ...finding,
      message: "Bandit flagged this security pattern. Review the reported rule and location.",
    })),
  };
}
