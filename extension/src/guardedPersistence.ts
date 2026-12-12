import * as fs from "fs";
import * as path from "path";
import { randomUUID } from "crypto";
import { decodeSource, encodeSource, matchesImage, type TextImage } from "./recovery";

export function sourceIdentity(file: string): string | null {
  try {
    const stat = fs.lstatSync(file);
    return stat.isFile() && stat.nlink === 1 && stat.ino !== 0 ? stat.dev + ":" + stat.ino : null;
  } catch {
    return null;
  }
}

/** Stage a sibling copy so partial writes do not truncate the live file. */
export function replaceReviewedSource(file: string, identity: string, from: TextImage, to: TextImage,
    stillCurrent: () => boolean): string | null {
  const bytes = encodeSource(to.text, to.encoding);
  if (!bytes || !stillCurrent() || sourceIdentity(file) !== identity ||
      fs.lstatSync(file).size !== from.byteLength) return null;
  const pending = path.join(path.dirname(file), ".sentinel-fix-" + randomUUID() + ".tmp");
  let stagedIdentity: string | null = null;
  try {
    fs.copyFileSync(file, pending, fs.constants.COPYFILE_EXCL);
    stagedIdentity = sourceIdentity(pending);
    if (!stagedIdentity || !matchesImage(decodeSource(fs.readFileSync(pending)), from)) return null;
    fs.writeFileSync(pending, bytes);
    // VS Code can process no editor changes on this extension-host stack.
    // Another process can still race the filesystem checks and rename.
    if (!matchesImage(decodeSource(fs.readFileSync(pending)), to) ||
        !stillCurrent() || sourceIdentity(file) !== identity ||
        fs.lstatSync(file).size !== from.byteLength ||
        !matchesImage(decodeSource(fs.readFileSync(file)), from) ||
        sourceIdentity(pending) !== stagedIdentity) return null;
    fs.renameSync(pending, file);
    return stagedIdentity;
  } finally {
    if (stagedIdentity && sourceIdentity(pending) === stagedIdentity) {
      try {
        fs.unlinkSync(pending);
      } catch {
        // Windows can refuse removal of our staging copy of a read-only file.
        try {
          if (process.platform === "win32" && sourceIdentity(pending) === stagedIdentity) {
            fs.chmodSync(pending, 0o600);
            fs.unlinkSync(pending);
          }
        } catch { /* The live file remains independently checked by recovery. */ }
      }
    }
  }
}
