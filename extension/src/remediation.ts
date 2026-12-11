/**
 * Explanatory remediation guidance (M7).
 *
 * This is *guidance*, not a security verdict, a scan result or an automated
 * fix.  Nothing here knows anything about the analysed source beyond the rule id
 * the engine reported; the UI labels every string from this module as general
 * guidance.  A verified deterministic fix (M8, `fixModel.ts`) is a separate,
 * clearly labelled surface and never comes from this table.
 *
 * Only rules whose meaning is stable and well documented are listed.  An
 * unknown rule gets a generic, honest fallback instead of invented specifics.
 */

import type { Finding } from "./types";

export const SQL_PARAMETER_GUIDANCE =
  "Leave driver placeholders unquoted and pass values separately through the driver. Use a fixed allowlist for table and column names.";

export interface RemediationGuidance {
  /** True when no rule-specific entry exists. */
  general: boolean;
  title: string;
  summary: string;
  steps: string[];
}

const GENERIC: RemediationGuidance = {
  general: true,
  title: "Review this location in context",
  summary:
    "No rule-specific guidance is bundled for this rule. The finding's message is the scanner's explanation; use it together with the surrounding code before changing anything.",
  steps: [
    "Open the reported location and trace how the value reaches it.",
    "Confirm whether untrusted input can influence the behaviour the rule flags.",
    "Fix the root cause rather than silencing the rule, and re-scan to compare results.",
  ],
};

const BY_RULE: Record<string, RemediationGuidance> = {
  B608: {
    general: true,
    title: "Build SQL with parameters",
    summary:
      "String-formatted SQL can let input change the query's structure. Parameterised queries keep data separate from SQL text.",
    steps: [
      "Replace string formatting with the database driver's unquoted placeholders.",
      "Pass user-controlled values as bound parameters, never as SQL text.",
      "Re-scan the file and confirm the finding is resolved without new findings.",
    ],
  },
  B105: passwordGuidance("B105"),
  B106: passwordGuidance("B106"),
  B107: passwordGuidance("B107"),
  B110: {
    general: true,
    title: "Do not hide failures",
    summary:
      "A bare `try/except/pass` hides errors, including security-relevant ones, and makes behaviour hard to audit.",
    steps: [
      "Catch only the exception types that can be handled meaningfully.",
      "Log or surface the failure with enough context to diagnose it.",
      "Avoid `pass` as the only handler unless the failure is provably harmless and documented.",
    ],
  },
  B112: {
    general: true,
    title: "Do not continue silently",
    summary:
      "`try/except/continue` can skip records on unexpected errors and leave the program in an inconsistent state.",
    steps: [
      "Handle the expected exception explicitly and decide whether continuing is correct.",
      "Record the skipped work so the omission is visible.",
      "Let unexpected exceptions propagate or fail the operation.",
    ],
  },
  B101: {
    general: true,
    title: "Do not rely on assert for runtime checks",
    summary:
      "Assertions can be removed when Python runs with optimisation enabled, so they are not a dependable security check.",
    steps: [
      "Use an explicit check that raises a suitable exception outside tests.",
      "Keep assertions for invariants in test code.",
      "Re-scan after changing the runtime check.",
    ],
  },
  B301: {
    general: true,
    title: "Avoid unpickling untrusted data",
    summary:
      "`pickle` can execute code while loading data, so it is unsafe for input you do not fully trust.",
    steps: [
      "Use a data-only format such as JSON for untrusted input.",
      "If pickle is unavoidable, verify integrity and origin before loading.",
      "Re-scan and confirm the unsafe deserialisation path is gone.",
    ],
  },
  B307: {
    general: true,
    title: "Avoid eval on untrusted input",
    summary:
      "`eval` executes arbitrary Python expressions. If any part of the input is attacker-controlled, it becomes code execution.",
    steps: [
      "Replace `eval` with explicit parsing or a lookup table of allowed operations.",
      "Validate the input against a strict allow-list if evaluation is truly required.",
      "Re-scan the file after the change.",
    ],
  },
  B324: {
    general: true,
    title: "Use a modern hash for security decisions",
    summary:
      "MD5 and SHA-1 are unsuitable where collision resistance matters, such as integrity or signature checks.",
    steps: [
      "Use SHA-256 or stronger for security-relevant hashing.",
      "Use a password hashing function (for example scrypt, bcrypt or Argon2) for passwords.",
      "Re-scan to confirm the weak hash use is resolved.",
    ],
  },
  B404: {
    general: true,
    title: "Review subprocess usage",
    summary:
      "Spawning external commands widens the attack surface. Command construction and argument handling matter more than the import itself.",
    steps: [
      "Pass an argument vector rather than a shell string.",
      "Never interpolate untrusted values into a shell command.",
      "Re-scan after reviewing every subprocess call site.",
    ],
  },
  B602: shellGuidance(),
  B603: shellGuidance(),
  B604: shellGuidance(),
  B605: shellGuidance(),
  B501: {
    general: true,
    title: "Verify TLS certificates",
    summary: "Disabling verification removes the server identity check. A trusted certificate or certificate authority bundle is needed to retain that check.",
    steps: [
      "Keep certificate verification enabled.",
      "Configure the intended private certificate authority if this service uses one.",
      "Re-scan the wrapper after reviewing the change.",
    ],
  },
  B323: {
    general: true,
    title: "Verify certificates and hostnames in TLS clients",
    summary: "An unverified client context can accept a certificate from an unintended peer.",
    steps: [
      "Use ssl.create_default_context for TLS clients.",
      "Provide the intended server hostname and configure any approved private certificate authority.",
      "Verify that the client connects only to the expected service after the change.",
    ],
  },
  B506: {
    general: true,
    title: "Use the safe YAML loader",
    summary:
      "`yaml.load` without a safe loader can construct arbitrary Python objects from untrusted documents.",
    steps: [
      "Use `yaml.safe_load` for untrusted input.",
      "Avoid custom constructors unless the input is fully trusted.",
      "Re-scan and confirm the unsafe loader call is gone.",
    ],
  },
  B201: {
    general: true,
    title: "Do not enable debug mode in production",
    summary:
      "A debug server can expose an interactive debugger and detailed internals to anyone who can reach it.",
    steps: [
      "Disable debug mode outside local development.",
      "Gate debug configuration behind an explicit development-only setting.",
      "Re-scan before deploying.",
    ],
  },
};

function passwordGuidance(ruleId: string): RemediationGuidance {
  return {
    general: true,
    title: "Do not embed credentials in source (" + ruleId + ")",
    summary:
      "A credential in source is copied into history, builds and backups, and cannot be rotated without a code change.",
    steps: [
      "Remove the literal from the file and rotate the exposed credential.",
      "Load the value from a secret store or environment variable at runtime.",
      "Re-scan and confirm the literal is gone from the repository history you control.",
    ],
  };
}

function shellGuidance(): RemediationGuidance {
  return {
    general: true,
    title: "Avoid shell execution",
    summary:
      "Running a command through a shell lets metacharacters in interpolated input change what executes.",
    steps: [
      "Use an argument list with `shell=False`.",
      "Select the executable from a fixed path or an explicit allowlist.",
      "Validate or avoid interpolating untrusted values into the command.",
      "Re-scan after changing the call.",
    ],
  };
}

export function guidanceFor(finding: Finding): RemediationGuidance {
  if (finding.ruleId === "CS-SQL-TAINT") return BY_RULE.B608;
  if (finding.ruleId === "CS-COMMAND-TAINT") return BY_RULE.B602;
  return BY_RULE[finding.ruleId] ?? GENERIC;
}
