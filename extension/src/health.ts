/**
 * Offline health and configuration diagnostics (M7).
 *
 * The report is built from observable facts only: whether a workspace folder is
 * open, which interpreter was resolved and whether it exists, what the engine
 * answered during an `initialize`/`ping` probe, and whether that engine reported
 * an installed scanner.  A check that did not run is `unknown`, never `ok`.
 *
 * Pure module; the probing itself lives in `workspaceController.ts`.
 */

import type {
  HealthItem,
  HealthLevel,
  HealthReport,
  ScannerDescription,
  ScannerAvailability,
} from "./types";

export type InterpreterSource = "setting" | "installed" | "path" | "workspace-venv";

export interface HealthInput {
  workspace: { folderNames: string[]; trusted: boolean };
  configuredPythonPath: string;
  interpreter: {
    pythonPath: string;
    source: InterpreterSource;
    /** null when existence cannot be checked before a launch (`path` source). */
    fileExists: boolean | null;
  } | null;
  engine: {
    checked: boolean;
    ok: boolean;
    /** Measured round-trip of the `initialize` request, or null. */
    handshakeMs: number | null;
    scanner: ScannerDescription | null;
    scanners?: ScannerAvailability[];
    dependencyAuditEnabled?: boolean;
    message: string | null;
  };
}

const LEVEL_RANK: Record<HealthLevel, number> = {
  ok: 0,
  unknown: 1,
  warning: 2,
  error: 3,
};

export function worstLevel(levels: readonly HealthLevel[]): HealthLevel {
  let worst: HealthLevel = "ok";
  for (const level of levels) {
    if (LEVEL_RANK[level] > LEVEL_RANK[worst]) {
      worst = level;
    }
  }
  return worst;
}

function workspaceItem(input: HealthInput): HealthItem {
  const names = input.workspace.folderNames;
  if (names.length === 0) {
    return {
      id: "workspace",
      label: "Workspace",
      level: "error",
      detail: "No folder is open. CODE SENTINEL scans a workspace folder.",
      action: null,
    };
  }
  const detail =
    names.length === 1
      ? "Folder: " + names[0] + "."
      : names.length + " folders are open; the selected folder is scanned.";
  return { id: "workspace", label: "Workspace", level: "ok", detail, action: null };
}

function trustItem(input: HealthInput): HealthItem {
  if (input.workspace.folderNames.length === 0) {
    return {
      id: "trust",
      label: "Workspace trust",
      level: "unknown",
      detail: "Requires an open workspace folder.",
      action: null,
    };
  }
  if (input.workspace.trusted) {
    return {
      id: "trust",
      label: "Workspace trust",
      level: "ok",
      detail: "The workspace is trusted.",
      action: null,
    };
  }
  return {
    id: "trust",
    label: "Workspace trust",
    level: "warning",
    detail:
      "Restricted Mode is on. The engine reads only files inside this workspace, but review the folder before scanning.",
    action: null,
  };
}

function interpreterItem(input: HealthInput): HealthItem {
  const interpreter = input.interpreter;
  if (interpreter === null) {
    return {
      id: "interpreter",
      label: "Python interpreter",
      level: "unknown",
      detail: "No interpreter was resolved because no workspace folder is open.",
      action: null,
    };
  }

  if (interpreter.fileExists === false) {
    return {
      id: "interpreter",
      label: "Python interpreter",
      level: "error",
      detail:
        "The " +
        interpreter.source +
        " interpreter does not exist: " +
        interpreter.pythonPath,
      action: "openSettings",
    };
  }

  if (interpreter.source === "path" && !input.engine.ok) {
    return {
      id: "interpreter",
      label: "Python interpreter",
      level: "warning",
      detail:
        "Python was found on PATH. The desktop engine check determines whether it can be used.",
      action: "openSettings",
    };
  }

  return {
    id: "interpreter",
    label: "Python interpreter",
    level: "ok",
    detail:
      (interpreter.source === "setting"
        ? "Configured interpreter: "
        : "Discovered interpreter: ") + interpreter.pythonPath,
    action: null,
  };
}

function configurationItem(input: HealthInput): HealthItem {
  const configured = input.configuredPythonPath.trim();
  if (configured === "") {
    return {
      id: "configuration",
      label: "Configuration",
      level: "ok",
      detail: "No custom interpreter is configured; automatic discovery is used.",
      action: null,
    };
  }
  return {
    id: "configuration",
    label: "Configuration",
    level: "ok",
    detail: "codeSentinel.pythonPath is set to " + configured + ".",
    action: null,
  };
}

function engineItem(input: HealthInput): HealthItem {
  if (!input.engine.checked) {
    return {
      id: "engine",
      label: "Analysis engine",
      level: "unknown",
      detail: "Not checked yet.",
      action: "runDiagnostics",
    };
  }
  if (!input.engine.ok) {
    return {
      id: "engine",
      label: "Analysis engine",
      level: "error",
      detail:
        input.engine.message === null
          ? "The engine could not be started."
          : input.engine.message,
      action: "showOutput",
    };
  }
  if (input.engine.scanners !== undefined && input.engine.scanners.length > 0) {
    const scanners = input.engine.scanners;
    const missing = scanners.filter((scanner) => !scanner.available);
    const auditEnabled = input.engine.dependencyAuditEnabled === true;
    const detail = scanners.map((scanner) => {
      const version = scanner.version === null ? "" : " " + scanner.version;
      const state = !scanner.available ? "unavailable" :
        scanner.name === "pip-audit" && !auditEnabled ? "network lookup disabled" : "detected";
      return scanner.name + version + " " + state;
    }).join(" · ");
    const setup = missing.flatMap(({ name }) => {
      if (name === "opengrep") return ["Set SENTINEL_OPENGREP to the installed executable."];
      if (name === "gitleaks") return ["Set SENTINEL_GITLEAKS to the installed executable."];
      if (name === "pip-audit") return ["Install pip-audit in the engine environment if you need dependency advisories."];
      return [];
    });
    const level = missing.length === scanners.length ? "error" :
      missing.length > 0 || !auditEnabled ? "warning" : "ok";
    return { id: "scanner", label: "Scanners", level,
      detail: [detail, ...setup].join(" "), action: level === "ok" ? null : "openSettings" };
  }
  const handshake =
    input.engine.handshakeMs === null
      ? "The engine answered initialize and ping."
      : "The engine answered initialize in " +
        String(input.engine.handshakeMs) +
        " ms and answered ping.";
  return {
    id: "engine",
    label: "Analysis engine",
    level: "ok",
    detail: handshake,
    action: null,
  };
}

function scannerItem(input: HealthInput): HealthItem {
  if (!input.engine.checked) {
    return {
      id: "scanner",
      label: "Scanner",
      level: "unknown",
      detail: "Requires a successful engine check.",
      action: "runDiagnostics",
    };
  }
  if (!input.engine.ok) {
    return {
      id: "scanner",
      label: "Scanner",
      level: "unknown",
      detail: "Unavailable because the engine check failed.",
      action: "runDiagnostics",
    };
  }
  const scanner = input.engine.scanner;
  if (scanner === null || scanner.version === null) {
    return {
      id: "scanner",
      label: "Scanner",
      level: "error",
      detail:
        "Bandit is not installed in the selected interpreter, so scan.file will answer -32014.",
      action: "openSettings",
    };
  }
  return {
    id: "scanner",
    label: "Scanner",
    level: "ok",
    detail: scanner.name + " " + scanner.version + " is installed.",
    action: null,
  };
}

/**
 * Build the report in fixed order.  The overall level is the worst item level,
 * so a single failed check is never hidden behind passing ones.
 */
export function buildHealthReport(input: HealthInput): HealthReport {
  const items: HealthItem[] = [
    workspaceItem(input),
    trustItem(input),
    interpreterItem(input),
    configurationItem(input),
    engineItem(input),
    scannerItem(input),
  ];
  return {
    level: worstLevel(items.map((item) => item.level)),
    checkedAt: input.engine.checked ? new Date().toISOString() : null,
    items,
  };
}

/** Empty state before the first check: explicitly unknown, never optimistic. */
export function emptyHealthReport(): HealthReport {
  return { level: "unknown", checkedAt: null, items: [] };
}
