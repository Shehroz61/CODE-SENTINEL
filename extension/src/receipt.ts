import * as fs from "fs";
import { isWorkspaceRelativePath } from "./findingModel";
import { SUPPORTED_FIX_RULES, type VerificationOutcome } from "./fixModel";
import { sha256Text } from "./recovery";

export const MAX_RECEIPT_BYTES = 16 * 1024;
export const MAX_RECEIPT_SOURCE_BYTES = 8 * 1024 * 1024;

type ReceiptVerification = VerificationOutcome | "unavailable" |
  "finding-observed-after-undo" | "finding-not-confirmed-after-undo";

export interface ReceiptFields {
  schemaVersion: 1 | 2;
  recordedAt: string;
  operation: "apply" | "undo";
  path: string;
  line: number;
  ruleId: string;
  planDigest: string;
  beforeSha256: string;
  afterSha256: string;
  diskWriteVerified: true;
  scanVerification: ReceiptVerification;
  targetFindingsAfter: number | null;
}

const baseKeys = ["schemaVersion", "recordedAt", "operation", "path", "line", "ruleId", "planDigest",
  "beforeSha256", "afterSha256", "diskWriteVerified", "scanVerification", "targetFindingsAfter"] as const;

/** A canonical, unkeyed checksum. Anyone able to edit a receipt can recompute it. */
export function receiptChecksum(fields: ReceiptFields): string {
  return sha256Text(JSON.stringify(baseKeys.map((key) => fields[key])));
}

function digest(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}

function receiptPath(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 4096 || !isWorkspaceRelativePath(value) ||
      !value.toLowerCase().endsWith(".py") || /[<>:"|?*\u0000-\u001f\u007f]/.test(value)) return false;
  const device = /^(?:con|prn|aux|nul|conin\$|conout\$|com[1-9¹²³]|lpt[1-9¹²³])$/i;
  return value.split("/").every((part) => part.length <= 255 && !/[. ]$/.test(part) && !device.test(part.split(".")[0].trimEnd()));
}

function validVerification(entry: Record<string, unknown>): boolean {
  const { operation, scanVerification, targetFindingsAfter: count } = entry;
  if (operation === "undo") {
    return count === null && (scanVerification === "finding-observed-after-undo" || scanVerification === "finding-not-confirmed-after-undo");
  }
  if (scanVerification === "fixed") return count === 0;
  if (scanVerification === "not-fixed") return typeof count === "number" && Number.isSafeInteger(count) && count > 0;
  return count === null && (scanVerification === "unavailable" || scanVerification === "verification-unavailable" ||
    scanVerification === "verification-failed");
}

export function inspectReceipt(value: unknown):
  { ok: true; fields: ReceiptFields; checksum: "matches" | "not-recorded" } | { ok: false; reason: string } {
  if (!value || typeof value !== "object" || Array.isArray(value)) return { ok: false, reason: "A receipt must be a JSON object." };
  const entry = value as Record<string, unknown>;
  const { schemaVersion, recordedAt, operation, path, line, ruleId, planDigest, beforeSha256, afterSha256 } = entry;
  if (schemaVersion !== 1 && schemaVersion !== 2) return { ok: false, reason: "Receipt version is unsupported." };
  const keys = schemaVersion === 2 ? [...baseKeys, "receiptSha256"] : baseKeys;
  if (Object.keys(entry).length !== keys.length || !keys.every((key) => Object.hasOwn(entry, key)) ||
      typeof recordedAt !== "string" || new Date(recordedAt).toJSON() !== recordedAt ||
      (operation !== "apply" && operation !== "undo") || !receiptPath(path) ||
      typeof line !== "number" || !Number.isSafeInteger(line) || line < 1 ||
      typeof ruleId !== "string" || !SUPPORTED_FIX_RULES.includes(ruleId) ||
      !digest(planDigest) || !digest(beforeSha256) || !digest(afterSha256) || beforeSha256 === afterSha256 ||
      entry.diskWriteVerified !== true || !validVerification(entry)) {
    return { ok: false, reason: "Receipt fields are incomplete or inconsistent." };
  }
  const fields = entry as unknown as ReceiptFields;
  if (schemaVersion === 1) return { ok: true, fields, checksum: "not-recorded" };
  if (entry.receiptSha256 !== receiptChecksum(fields)) return { ok: false, reason: "The recorded receipt checksum differs from its contents." };
  return { ok: true, fields, checksum: "matches" };
}

/** Read only a regular file, consuming at most the allowed size and one sentinel byte. */
export async function readBoundedReceiptFile(file: string, limit: number): Promise<Uint8Array | undefined> {
  const initial = fs.lstatSync(file);
  if (!initial.isFile() || initial.size > limit) return undefined;
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0) | (fs.constants.O_NOFOLLOW ?? 0);
  const handle = await fs.promises.open(file, flags);
  try {
    const start = await handle.stat();
    if (!start.isFile() || start.size > limit) return undefined;
    const bytes = new Uint8Array(start.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    const end = await handle.stat();
    return offset === start.size && end.size === start.size && end.mtimeMs === start.mtimeMs
      ? bytes.subarray(0, offset) : undefined;
  } finally {
    await handle.close();
  }
}

export function receiptDiskMatch(fields: ReceiptFields, currentSha256: string | undefined): "after" | "before" | "different" | "unavailable" {
  if (currentSha256 === undefined) return "unavailable";
  if (currentSha256 === fields.afterSha256) return "after";
  if (currentSha256 === fields.beforeSha256) return "before";
  return "different";
}
