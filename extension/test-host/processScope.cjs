"use strict";

/** A sibling checkout with the same prefix belongs to a different test run. */
function inWorkspace(command, workspace, platform = process.platform) {
  const normalize = platform === "win32" ? (text) => text.replaceAll("\\", "/").toLowerCase() : (text) => text;
  const line = normalize(command);
  const root = normalize(workspace);
  for (let index = line.indexOf(root); index >= 0; index = line.indexOf(root, index + root.length)) {
    const next = line[index + root.length];
    if (next === undefined || next === "/" || next === '"' || /\s/.test(next)) return true;
  }
  return false;
}

module.exports = { inWorkspace };
