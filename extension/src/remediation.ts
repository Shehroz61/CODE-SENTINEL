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

import { findingScanner, isWorkspaceRelativePath } from "./findingModel";
import type { Finding, FindingView } from "./types";

export const SQL_PARAMETER_GUIDANCE =
  "Leave driver placeholders unquoted and pass values separately through the driver. Use a fixed allowlist for table and column names.";

export const PASSWORD_HASH_EXAMPLE = [
  "import hashlib, hmac, os",
  "",
  "def hash_password(password):",
  "    salt = os.urandom(16)",
  "    params = dict(n=16384, r=8, p=1)",
  "    digest = hashlib.scrypt(password.encode(), salt=salt, **params)",
  "    return salt, params, digest",
  "",
  "def verify_password(password, record):",
  "    salt, params, expected = record",
  "    actual = hashlib.scrypt(password.encode(), salt=salt, **params)",
  "    return hmac.compare_digest(actual, expected)",
].join("\n");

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
      "For SQLite, use cursor.execute(\"SELECT name FROM users WHERE id = ?\", (user_id,)).",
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
  B302: {
    general: true,
    title: "Use a data format for untrusted input",
    summary: "Python's marshal format is intended for internal interpreter use and cannot safely consume untrusted serialized data.",
    steps: [
      "Use a format such as JSON with explicit structure, size and type validation.",
      "Migrate the producer and consumer together and review backwards compatibility.",
      "Scan the updated code and review the remaining deserialize paths."
    ],
  },
  B306: {
    general: true,
    title: "Create temporary files atomically",
    summary: "Generating a temporary path and opening it later leaves a window for another process to claim that path.",
    steps: [
      "Create and open the file atomically using tempfile.TemporaryFile, NamedTemporaryFile, or mkstemp.",
      "Review file visibility, permissions and cleanup across supported platforms.",
      "Use the returned file or descriptor directly and scan again."
    ],
  },
  B307: {
    general: true,
    title: "Avoid eval on untrusted input",
    summary:
      "`eval` executes arbitrary Python expressions. If any part of the input is attacker-controlled, it becomes code execution.",
    steps: [
      "Replace `eval` with explicit parsing or a lookup table of allowed operations.",
      "For literal data, ast.literal_eval accepts Python literals. It will reject ordinary calculations. For a calculator, parse only the required operators and bound the input size.",
      "Re-scan the file after the change.",
    ],
  },
  B324: {
    general: true,
    title: "Use a modern hash for security decisions",
    summary:
      "MD5 and SHA-1 are unsuitable where collision resistance matters, such as integrity or signature checks.",
    steps: [
      "For passwords use scrypt or Argon2 with a fresh salt per password. Store the digest, salt and parameters. Verify with the same salt and parameters using a constant-time comparison. Migrate existing hashes at login.",
      "For non-password integrity checks use SHA-256 or stronger.",
      "Re-scan to confirm the weak hash use is resolved.",
    ],
  },
  B311: {
    general: true,
    title: "Use a secure random generator for security decisions",
    summary: "Predictable values can expose reset links, session tokens or verification codes.",
    steps: ["Use secrets.token_urlsafe(32) for opaque tokens. For an integer between lo and hi inclusive, use lo + secrets.randbelow(hi - lo + 1).",
      "Check the token length, expiration and storage. Keep ordinary random for simulations."],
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
  B603: {
    ...shellGuidance(),
    title: "Check the executable and its arguments",
    summary: "Avoiding the shell reduces injection risk. An unexpected executable or user-controlled option can still change what runs.",
    steps: ["Choose a trusted executable path.", "Pass separate arguments and validate allowed options and input values.", "Check how output and errors are handled."],
  },
  B604: shellGuidance(),
  B605: shellGuidance(),
  B606: shellGuidance(),
  B607: shellGuidance(),
  B501: {
    general: true,
    title: "Verify TLS certificates",
    summary: "TLS certificate verification is off. The client cannot confirm the server’s identity.",
    steps: [
      "Set verify=True to check the server certificate. Keep the existing timeout.",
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
      "Revoke the exposed credential and rotate any dependent credentials. Review recent use with the issuing service.",
      "Remove the literal and load the replacement from an approved secret store or managed runtime injection.",
      "For example, read os.environ[\"SERVICE_TOKEN\"] from a runtime populated by your secret manager. Never commit the value.",
      "Review repository history, artifacts and logs for copies, then scan again.",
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
      "If the command only echoes a string, return or print the string directly. No subprocess is needed.",
      "Use an argument list with `shell=False`. For example, subprocess.run([trusted_program, validated_name], check=True).",
      "Select the executable from a fixed path or an explicit allowlist.",
      "Validate or avoid interpolating untrusted values into the command.",
      "Re-scan after changing the call.",
    ],
  };
}

export function aiFixManualReason(finding: FindingView): string | undefined {
  if (findingScanner(finding.ruleId) === "pip-audit") {
    return "This advisory requires a reviewed dependency upgrade using the published advisory. Use the manual steps below.";
  }
  if (finding.trace?.some((step) => step.path !== finding.path) ||
      finding.related?.some((observation) => observation.path !== finding.path)) {
    return "This finding depends on evidence in another file. Review the linked locations together using the manual steps below.";
  }
  if (!isWorkspaceRelativePath(finding.path) || !/\.py$/i.test(finding.path)) {
    return "Automatic edits require a workspace Python file. Other file types have no Python syntax or recovery check.";
  }
  return undefined;
}

export function advisoryEvidence(finding: Finding): string | undefined {
  const match = /^([a-z0-9][a-z0-9._-]{0,127}) ([0-9][a-z0-9.!+_-]{0,95}) matches advisory ([A-Za-z0-9-]{1,64})\.(?: Advisory lists fixed versions: [0-9][a-z0-9.!+_, -]{0,1030}\.)?$/i.exec(finding.message);
  if (match && finding.ruleId === "PA-" + match[3]) return match[0];
}

export function guidanceFor(finding: Finding): RemediationGuidance {
  if (/^GL-|^B10[567]$/.test(finding.ruleId) || [259, 321, 798].includes(finding.cwe ?? 0)) {
    return passwordGuidance("credential exposure");
  }
  if (finding.ruleId.startsWith("PA-")) {
    const advisory = finding.ruleId.slice(3);
    return {
      general: true,
      title: "Review the affected dependency and advisory",
      summary: (advisoryEvidence(finding) ? advisoryEvidence(finding) + " " : "") + "The finding identifies a declared version and advisory. Fixed version information must come from the advisory or maintainer.",
      steps: [
        "Find " + advisory + " in the project or package maintainer's advisory database and confirm the affected version range.",
        "Choose a compatible version listed as fixed, then update the dependency declaration and lockfile through your normal review process.",
        "Review transitive dependencies and re-run the dependency audit when lookup consent is enabled.",
      ],
    };
  }
  if (finding.ruleId === "OG-python-yaml-unsafe-load") return BY_RULE.B506;
  if (finding.ruleId === "OG-python-tls-verification-disabled") return BY_RULE.B501;
  if (finding.ruleId === "B403") return BY_RULE.B301;
  if (finding.ruleId === "B303") return BY_RULE.B324;
  if (finding.ruleId === "CS-SQL-TAINT") return BY_RULE.B608;
  if (finding.ruleId === "CS-COMMAND-TAINT") return BY_RULE.B602;
  if (/^(?:OG|CS|AI)-/.test(finding.ruleId)) {
    const weakness = finding.cwe ?? 0;
    const shared = ({ 89: "B608", 78: "B602", 94: "B307", 95: "B307", 295: "B501", 327: "B324",
      338: "B311", 489: "B201", 502: "B301" } as Record<number, string>)[weakness];
    if (shared && BY_RULE[shared]) return BY_RULE[shared];
    const action = ({
      22: "Resolve the path under an approved base directory and check containment and symbolic links before access.",
      79: "Keep automatic escaping enabled and escape dynamic content for the output context.",
      347: "Verify the signature with trusted keys and an allowlist of expected algorithms.",
      601: "Use a fixed destination mapping or validate relative redirects.",
      614: "Set Secure and HttpOnly where appropriate and choose a SameSite policy.",
      918: "Allowlist destinations. Validate redirects and resolved addresses before connecting.",
    } as Record<number, string>)[weakness];
    return { general: true, title: "Review " + finding.ruleName.toLowerCase(), summary: finding.message,
      steps: [action ?? "Review the flagged API and confirm the application's trust boundary.", "Preview and re-scan the reviewed change."] };
  }
  return BY_RULE[finding.ruleId] ?? GENERIC;
}
