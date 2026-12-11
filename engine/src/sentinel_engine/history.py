"""Local project scan history. Only allowlisted finding metadata is stored."""

import json
import re
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path, PurePosixPath

FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")
RULE = re.compile(r"[A-Za-z0-9._-]{1,120}\Z")
TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z\Z")
PHASES = {"completed", "partial", "cancelled", "failed"}
RETENTION = 50
MAX_ENTRIES = 10000
MAX_SUPPRESSIONS = 1000

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY, scope TEXT NOT NULL, finished TEXT NOT NULL,
  phase TEXT NOT NULL, coverage TEXT NOT NULL, comparison TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS scans_scope_id ON scans(scope, id DESC);
CREATE TABLE IF NOT EXISTS observations (
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL, path TEXT NOT NULL, line INTEGER NOT NULL,
  rule_id TEXT NOT NULL, priority INTEGER NOT NULL,
  PRIMARY KEY (scan_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS suppressions (
  scope TEXT NOT NULL, fingerprint TEXT NOT NULL, path TEXT NOT NULL,
  line INTEGER NOT NULL, rule_id TEXT NOT NULL, reason TEXT NOT NULL,
  created TEXT NOT NULL, PRIMARY KEY (scope, fingerprint)
);
CREATE TABLE IF NOT EXISTS scan_support (
  scan_id INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
  detail TEXT NOT NULL
);
"""

SCANNERS = {"bandit", "semantic", "opengrep", "gitleaks", "pip-audit"}


def scanner_for(rule: str) -> str:
    return {"CS": "semantic", "OG": "opengrep", "GL": "gitleaks", "PA": "pip-audit"}.get(rule.partition("-")[0], "bandit")


def valid_path(path: object) -> bool:
    return (isinstance(path, str) and 0 < len(path) <= 1024
            and not PurePosixPath(path).is_absolute()
            and not any(segment in {"", ".", ".."} for segment in path.split("/"))
            and not any(ord(char) < 32 or char in "\\:" for char in path))


def scan_fields(scan: dict) -> tuple:
    phase, finished, coverage = (scan.get(key) for key in ("phase", "finishedAt", "coverage"))
    if not isinstance(phase, str) or phase not in PHASES or not isinstance(finished, str) \
            or not TIMESTAMP.fullmatch(finished) or not isinstance(coverage, str) or not FINGERPRINT.fullmatch(coverage):
        raise ValueError("invalid scan metadata")
    findings = scan.get("findings")
    if not isinstance(findings, list) or len(findings) > MAX_ENTRIES:
        raise ValueError("history finding limit exceeded")
    observations = {}
    trace_paths = {}
    evidence = {}
    for item in findings:
        if not isinstance(item, dict):
            raise ValueError("invalid finding metadata")
        fingerprint, path, line, rule, priority = (
            item.get(key) for key in ("fingerprint", "path", "line", "ruleId", "priority")
        )
        if (not isinstance(fingerprint, str) or not FINGERPRINT.fullmatch(fingerprint)
                or not valid_path(path) or type(line) is not int or not 1 <= line <= 2**31 - 1
                or not isinstance(rule, str) or not RULE.fullmatch(rule)
                or type(priority) is not int or not 0 <= priority <= 100):
            raise ValueError("invalid finding metadata")
        observations[fingerprint] = (path, line, rule, priority)
        if "evidenceKey" in item:
            key = item["evidenceKey"]
            if not isinstance(key, str) or not FINGERPRINT.fullmatch(key):
                raise ValueError("invalid history evidence key")
            evidence[fingerprint] = key
        if "tracePaths" in item:
            paths = item["tracePaths"]
            if not isinstance(paths, list) or not 1 <= len(paths) <= 20 or not all(valid_path(p) for p in paths) or path not in paths:
                raise ValueError("invalid history trace paths")
            trace_paths[fingerprint] = sorted(set(paths))
    files = scan.get("fileCoverage")
    support = None
    if files is not None:
        if not isinstance(files, dict) or len(files) > 2000:
            raise ValueError("invalid file coverage")
        for path, scanners in files.items():
            if not valid_path(path) or not isinstance(scanners, dict) or not scanners.keys() <= SCANNERS or any(
                    not isinstance(version, str) or not 1 <= len(version) <= 120 or not version.isprintable()
                    for version in scanners.values()):
                raise ValueError("invalid scanner coverage")
        manifests = scan.get("manifestDeclarations", {})
        if not isinstance(manifests, dict) or len(manifests) > 64 or any(
                not valid_path(path) or not isinstance(key, str) or not FINGERPRINT.fullmatch(key)
                for path, key in manifests.items()):
            raise ValueError("invalid history manifest declarations")
        support = {"files": files, "traces": trace_paths, "evidence": evidence, "manifests": manifests}
    return phase, finished, coverage, observations, support


def suppression_fields(change: dict) -> tuple:
    action, fingerprint = change.get("action"), change.get("fingerprint")
    if not isinstance(fingerprint, str) or not FINGERPRINT.fullmatch(fingerprint):
        raise ValueError("invalid suppression fingerprint")
    if action == "restore" and set(change) == {"action", "fingerprint"}:
        return action, fingerprint
    if action != "suppress" or set(change) != {"action", "fingerprint", "path", "line", "ruleId", "reason"}:
        raise ValueError("invalid suppression action")
    path, line, rule, reason = (change[key] for key in ("path", "line", "ruleId", "reason"))
    if (not valid_path(path) or type(line) is not int or not 1 <= line <= 2**31 - 1
            or not isinstance(rule, str) or not RULE.fullmatch(rule)
            or not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 240
            or not reason.isprintable()):
        raise ValueError("invalid suppression metadata")
    return action, fingerprint, path, line, rule, reason.strip()


def access_history(database: Path, workspace: str, scan: dict | None, change: dict | None = None) -> dict:
    """Record atomically and return the most recent runs for this workspace."""
    prepared = scan_fields(scan) if scan is not None else None
    mutation = suppression_fields(change) if change is not None else None
    if prepared is not None and mutation is not None:
        raise ValueError("scan and suppression changes are separate requests")
    scope = sha256(workspace.encode("utf-8")).hexdigest()
    database.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(database, timeout=0.25)) as connection:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript(SCHEMA)
        with connection:
            comparison = None
            if prepared is not None:
                connection.execute("BEGIN IMMEDIATE")
                comparison = record(connection, scope, prepared)
            if mutation is not None:
                connection.execute("BEGIN IMMEDIATE")
                action, fingerprint, *details = mutation
                if action == "restore":
                    connection.execute("DELETE FROM suppressions WHERE scope = ? AND fingerprint = ?", (scope, fingerprint))
                else:
                    count = connection.execute(
                        "SELECT count(*) FROM suppressions WHERE scope = ? AND fingerprint <> ?",
                        (scope, fingerprint),
                    ).fetchone()[0]
                    if count >= MAX_SUPPRESSIONS:
                        raise ValueError("suppression limit exceeded")
                    stamp = datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                    connection.execute("INSERT OR REPLACE INTO suppressions VALUES (?, ?, ?, ?, ?, ?, ?)",
                                       (scope, fingerprint, *details, stamp))
            rows = connection.execute(
                "SELECT id, finished, phase, comparison FROM scans WHERE scope = ? ORDER BY id DESC LIMIT 8",
                (scope,),
            ).fetchall()
            suppressions = connection.execute(
                "SELECT fingerprint, path, line, rule_id, reason, created FROM suppressions "
                "WHERE scope = ? ORDER BY path, line, rule_id, fingerprint", (scope,)
            ).fetchall()
    return {
        "comparison": comparison,
        "suppressions": [dict(zip(("fingerprint", "path", "line", "ruleId", "reason", "createdAt"), row))
                         for row in suppressions],
        "recent": [{"id": index, "finishedAt": finished, "phase": phase, **json.loads(summary)}
                   for index, finished, phase, summary in rows],
    }


def record(connection: sqlite3.Connection, scope: str, prepared: tuple) -> dict:
    phase, finished, coverage, observations, support = prepared
    base = connection.execute(
        "SELECT id, phase FROM scans WHERE scope = ? AND coverage = ? "
        "AND phase IN ('completed', 'partial') "
        "ORDER BY CASE WHEN ? AND phase = 'completed' THEN 0 ELSE 1 END, id DESC LIMIT 1",
        (scope, coverage, phase == "completed"),
    ).fetchone()
    previous = {}
    if base:
        previous = {fingerprint: (path, line, rule) for fingerprint, path, line, rule in connection.execute(
            "SELECT fingerprint, path, line, rule_id FROM observations WHERE scan_id = ?", (base[0],)
        )}
    baseline = set(previous)
    current = set(observations)
    suppressed = {row[0] for row in connection.execute(
        "SELECT fingerprint FROM suppressions WHERE scope = ?", (scope,)
    )}
    absent = baseline - current
    comparable_resolution = phase == "completed" and base is not None and base[1] == "completed"
    legacy_alternatives = {(observations[item][0], observations[item][2]) for item in current - baseline}
    covered_absences = {item for item in absent if (previous[item][0], previous[item][2]) not in legacy_alternatives
                        } if comparable_resolution and support is None else set()
    possibly_moved = set()
    advisory_absences = set()
    advisory_changed_manifest = set()
    if support is not None:
        comparable_resolution = False
        row = connection.execute("SELECT detail FROM scan_support WHERE scan_id = ?", (base[0],)).fetchone() if base else None
        if row and phase in {"completed", "partial"}:
            before = json.loads(row[0])
            shared = {(path, scanner) for path, scanners in support["files"].items() for scanner, version in scanners.items()
                      if before["files"].get(path, {}).get(scanner) == version}
            comparable_resolution = bool(shared)
            current_sites = {(path, line, rule) for path, line, rule, _ in observations.values()}
            new_evidence = {}
            new_signatures = set()
            for item in current - baseline:
                path, _, rule, _ = observations[item]
                key = support["evidence"].get(item)
                new_evidence.setdefault((path, rule), set()).add(key)
                if key is not None:
                    new_signatures.add((rule, key))
            for fingerprint in absent:
                path, line, rule = previous[fingerprint]
                scanner = scanner_for(rule)
                paths = before["traces"].get(fingerprint, []) if scanner == "semantic" else [path]
                if not paths or not all((location, scanner) in shared for location in paths):
                    continue
                alternatives = new_evidence.get((path, rule), set())
                key = before.get("evidence", {}).get(fingerprint)
                if (path, line, rule) in current_sites or (rule, key) in new_signatures or (
                        alternatives and (key is None or None in alternatives)):
                    possibly_moved.add(fingerprint)
                    continue
                if scanner == "pip-audit":
                    advisory_absences.add(fingerprint)
                    old = before.get("manifests", {}).get(path)
                    new = support["manifests"].get(path)
                    if old and new and old != new:
                        advisory_changed_manifest.add(fingerprint)
                    continue
                covered_absences.add(fingerprint)
    # Older clients may supply no per-scanner metadata. External observations
    # can never qualify as possible code remediation, even on that path.
    covered_absences = {item for item in covered_absences if scanner_for(previous[item][2]) != "pip-audit"}
    potentially_resolved = covered_absences - suppressed
    comparison = {
        "baselineId": base[0] if base else None,
        "findingCount": len(current),
        "suppressed": len(current & suppressed),
        "new": len(current - baseline),
        "recurring": len(current & baseline),
        "potentiallyResolved": len(potentially_resolved) if comparable_resolution else None,
        "suppressedNotObserved": len(absent & suppressed) if base else None,
        "unobserved": len(absent - covered_absences - advisory_absences - suppressed) if base else None,
        "possiblyMoved": len(possibly_moved - suppressed) if base else None,
        "advisoriesNotObserved": len(advisory_absences - suppressed) if base else None,
        "advisoriesWithChangedDeclarations": len(advisory_changed_manifest - suppressed) if base else None,
    }
    cursor = connection.execute(
        "INSERT INTO scans(scope, finished, phase, coverage, comparison) VALUES (?, ?, ?, ?, ?)",
        (scope, finished, phase, coverage, json.dumps(comparison)),
    )
    if support is not None:
        connection.execute("INSERT INTO scan_support VALUES (?, ?)", (cursor.lastrowid, json.dumps(support)))
    connection.executemany(
        "INSERT INTO observations VALUES (?, ?, ?, ?, ?, ?)",
        [(cursor.lastrowid, fingerprint, *metadata) for fingerprint, metadata in observations.items()],
    )
    connection.execute(
        "DELETE FROM scans WHERE scope = ? AND id IN "
        "(SELECT id FROM scans WHERE scope = ? ORDER BY id DESC LIMIT -1 OFFSET ?)",
        (scope, scope, RETENTION),
    )
    return {
        **comparison,
        "newFingerprints": sorted(current - baseline),
        "recurringFingerprints": sorted(current & baseline),
        "potentiallyResolvedFindings": [
            {"fingerprint": item, "path": previous[item][0], "line": previous[item][1], "ruleId": previous[item][2]}
            for item in sorted(potentially_resolved)
        ] if comparable_resolution else None,
    }
