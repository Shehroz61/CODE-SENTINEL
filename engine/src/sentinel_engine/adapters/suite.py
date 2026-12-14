"""Optional scanners composed on the existing single scan worker."""

from __future__ import annotations

import importlib.metadata
import json
import os
import re
import sys
import tempfile
import time
import yaml
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .bandit import BanditAdapter, ScannerProcess, ScannerUnavailable
from ..dependencies import ADVISORY_ID, VERSION as FIX_VERSION, Manifest, is_manifest, package_name, read_manifest, read_pins
from ..findings import Finding, sort_findings, sort_key
from ..native_tools import discover, workspace_roots

NAMES = ("bandit", "opengrep", "gitleaks", "pip-audit")
RULES_DIR = Path(__file__).resolve().parent
RULE_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}\Z")
TEXT_EXTENSIONS = {".py", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties",
                   ".env", ".pem", ".key", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".cmd", ".bat",
                   ".lock", ".tf", ".tfvars", ".xml", ".md", ".js", ".ts", ".html", ".sql", ".csv", ".service"}
OPENGREP_CONFIGS = ("opengrep_rules.yml", "opengrep_gitlab.yml")
SECRET_CONFIG = (RULES_DIR / "gitleaks.toml").read_text(encoding="utf-8")
DOTENV_RULE = r"""
[[rules]]
id = "sentinel-dotenv-credential"
description = "Unquoted credential in an environment file"
regex = '''(?mi)^[ \t]*(?:export[ \t]+)?(?:[A-Z0-9]+_)*(?:PASSWORD|SECRET|SECRET_KEY|API_KEY|TOKEN)[ \t]*=[ \t]*([A-Z0-9_@.!+/=-]{8,128})[ \t]*(?:#[^\r\n]*)?\r?$'''
secretGroup = 1
"""
OPENGREP_RULES = {}
for config in OPENGREP_CONFIGS:
    for rule in yaml.safe_load((RULES_DIR / config).read_bytes())["rules"]:
        meta = rule["metadata"]
        cwe = re.fullmatch(r"CWE-(\d+)", meta.get("cwe", ""))
        severity = meta.get("security-severity", "").lower()
        OPENGREP_RULES[rule["id"]] = (
            int(cwe[1]) if cwe else None, meta["shortDescription"], rule["message"],
            severity if severity in ("high", "medium", "low")
            else {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(rule["severity"], "undefined"),
        )
BANDIT_MESSAGES = {
    "B506": "Use a safe YAML loader for untrusted data.",
    "B608": "Possible SQL injection through string-based query construction.",
    "B105": "Possible hardcoded secret. The matching value is omitted.",
    "B106": "Possible hardcoded secret in a function argument. The matching value is omitted.",
    "B107": "Possible hardcoded secret in a default argument. The matching value is omitted.",
    "B110": "This exception handler silently discards errors.",
}


def is_supported(path: str) -> bool:
    target = Path(path.lower())
    return bool(target.name) and (target.suffix in TEXT_EXTENSIONS or "." not in target.name[1:]
                                  or target.name.startswith(".env.") or target.name.endswith(".env.local"))


class ScannerSuite:
    def __init__(self, workspace: str, bandit: BanditAdapter, timeout_s: float) -> None:
        self.workspace = workspace
        self.bandit = bandit
        self.processes = {
            name: ScannerProcess(workspace, name=name, timeout_s=timeout_s) for name in NAMES[1:]
        }
        self.tools = {name: self._executable(name) for name in ("opengrep", "gitleaks")}
        try:
            self.pip_version = importlib.metadata.version("pip-audit")
        except importlib.metadata.PackageNotFoundError:
            self.pip_version = None

    def _executable(self, name: str) -> str | None:
        candidate, _, _ = discover(name, (Path(self.workspace), *workspace_roots()))
        return str(candidate) if candidate else None

    def describe(self) -> list[dict]:
        bandit = self.bandit.describe()
        return [
            {**bandit, "available": bandit["version"] is not None},
            *[
                {"name": name, "version": None, "available": self.tools[name] is not None}
                for name in ("opengrep", "gitleaks")
            ],
            {"name": "pip-audit", "version": self.pip_version, "available": self.pip_version is not None},
        ]

    def cancel(self) -> None:
        self.bandit.cancel()
        for process in self.processes.values():
            process.cancel()

    def scan(
        self, path: str, relative: str, audit_enabled: bool, *, verify_versions: bool = False
    ) -> tuple[list[Finding], list[dict], dict | None]:
        python = path.lower().endswith(".py")
        manifest_path = is_manifest(path)
        manifest = None
        if manifest_path:
            try:
                manifest = read_manifest(path)
            except (OSError, ValueError):
                pass

        def scan_one(scanner: dict) -> tuple[list[Finding], dict, list]:
            findings: list[Finding] = []
            audited = []
            started = time.perf_counter()
            name = scanner["name"]
            status, detail = "complete", None
            applicable = python if name in ("bandit", "opengrep") else manifest_path if name == "pip-audit" else True
            if self.bandit.cancelled:
                return [], {}, []
            if not applicable:
                status = "not-applicable"
            elif not scanner["available"]:
                status, detail = "unavailable", "Scanner executable or package is not installed."
            elif name == "pip-audit" and not audit_enabled:
                status, detail = "disabled", "Advisory lookup is disabled. Enable it to send pinned package names and versions to PyPI."
            else:
                try:
                    if name == "bandit":
                        batch, version = self.bandit.scan(path)
                        scanner["version"] = version
                        findings.extend(finding.model_copy(update={
                            "path": relative,
                            "message": BANDIT_MESSAGES.get(finding.ruleId, "Bandit flagged this security pattern. Review the reported rule and location."),
                        }) for finding in batch)
                    elif name == "opengrep":
                        batch, partial, version = self._opengrep(path, relative)
                        findings.extend(batch)
                        scanner["version"] = version
                        if partial:
                            status, detail = "partial", "Opengrep reported a parse error or could not confirm that the file was scanned."
                    elif name == "gitleaks":
                        findings.extend(self._gitleaks(path, relative))
                        if verify_versions:
                            scanner["version"] = self._gitleaks_version()
                    else:
                        if manifest is None:
                            raise ValueError("unreadable manifest")
                        batch, skipped, audited = self._audit(manifest, relative)
                        findings.extend(batch)
                        if skipped:
                            status, detail = "partial", "Some dependency entries were unsupported or advisory data was unavailable."
                except (ScannerUnavailable, OSError, UnicodeError, ValueError, TypeError, KeyError, AttributeError):
                    # No child output, paths from tool reports, source, or parser exceptions are logged.
                    status, detail = "failed", (
                        "Dependency audit did not return a usable report. Check PyPI connectivity and the manifest."
                        if name == "pip-audit" else "Scanner did not return a usable report. Check the installation and try again."
                    )
            duration = round((time.perf_counter() - started) * 1000, 3)
            return findings, {**scanner, "status": status, "detail": detail, "durationMs": duration}, audited

        # Overlap only independent processes for one Python file. Each adapter
        # retains its own timeout and cancellation latch. Merge in scanner order.
        scanners = {item["name"]: item for item in self.describe()}
        if python and self.tools["gitleaks"]:
            with ThreadPoolExecutor(max_workers=1, thread_name_prefix="sentinel-secret") as pool:
                secrets = pool.submit(scan_one, scanners["gitleaks"])
                results = {name: secrets.result() if name == "gitleaks" else scan_one(item)
                           for name, item in scanners.items()}
        else:
            results = {name: scan_one(item) for name, item in scanners.items()}
        findings = [finding for batch, _, _ in results.values() for finding in batch]
        coverage = [report for _, report, _ in results.values() if report]
        _, audit, audited = results["pip-audit"]
        inventory = {
            "path": relative, "sha256": manifest.sha256 if manifest else None,
            "declarations": manifest.declarations if manifest else [], "omitted": manifest.omitted if manifest else 0,
            "advisoryCoverage": audit.get("status", "unavailable"), "audited": audited,
        } if manifest_path else None
        return sort_findings({sort_key(item): item for item in findings}.values()), coverage, inventory

    def _report(self, name: str, args: list[str], *, stdin=None, allowed=(0,), env=None):
        output, code = self.processes[name].run(
            args, stdin=stdin, cwd=sys.base_prefix, env=env
        )
        if code not in allowed:
            raise ScannerUnavailable("scanner returned an unsuccessful exit status")
        return json.loads(output)

    def _opengrep(self, path: str, relative: str) -> tuple[list[Finding], bool, str | None]:
        env = {key: value for key, value in os.environ.items() if not key.startswith(("SEMGREP_", "OPENGREP_"))}
        env.update({"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"})
        result = self._report("opengrep", [
            self.tools["opengrep"], "scan", "--json", "--no-git-ignore", "--no-rewrite-rule-ids", "--jobs=1",
            *(arg for config in OPENGREP_CONFIGS for arg in ("--config", str(RULES_DIR / config))), "--", path,
        ], env=env, allowed=(0, 3))
        if not isinstance(result.get("results"), list) or not isinstance(result.get("errors"), list):
            raise ValueError("invalid result")
        findings = []
        unrecognized = False
        for item in result["results"]:
            rule = item["check_id"]
            if rule not in OPENGREP_RULES:
                unrecognized = True
                continue
            cwe, title, message, severity = OPENGREP_RULES[rule]
            column = item["start"].get("col")
            findings.append(Finding(path=relative, ruleId="OG-" + rule, ruleName=title,
                                    severity=severity, confidence="medium", cwe=cwe,
                                    message=message, line=item["start"]["line"],
                                    col=column - 1 if type(column) is int and column > 0 else None))
        scanned = result.get("paths", {}).get("scanned")
        version = result.get("version")
        version = version if isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+", version) else None
        return findings, bool(result["errors"] or result.get("skipped_rules")) or not scanned or unrecognized, version

    def _gitleaks_version(self) -> str | None:
        try:
            output, status = self.processes["gitleaks"].run([self.tools["gitleaks"], "version"], cwd=sys.base_prefix)
        except (OSError, ScannerUnavailable):
            return None
        version = output.strip() if len(output) <= 64 else b""
        if status == 0 and re.fullmatch(rb"\d{1,4}\.\d{1,4}\.\d{1,4}", version):
            return version.decode("ascii")
        return None

    def _gitleaks(self, path: str, relative: str) -> list[Finding]:
        name = Path(relative).name.lower()
        dotenv = name == ".env" or name.startswith(".env.") or name.endswith((".env", ".env.local"))
        env = {key: value for key, value in os.environ.items() if not key.startswith("GITLEAKS_")}
        env["GITLEAKS_CONFIG_TOML"] = SECRET_CONFIG + (DOTENV_RULE if dotenv else "")
        with open(path, "rb") as source:
            rows = self._report("gitleaks", [
                self.tools["gitleaks"], "stdin", "--no-banner", "--redact=100",
                "--report-format", "json", "--report-path", "-", "--ignore-gitleaks-allow",
            ], stdin=source, allowed=(0, 1), env=env)
        if not isinstance(rows, list):
            raise ValueError("invalid secret report")
        findings = []
        for item in rows:
            rule = item["RuleID"]
            if not RULE_ID.fullmatch(rule):
                raise ValueError("invalid secret rule")
            findings.append(Finding(
                path=relative, ruleId="GL-" + rule, ruleName="Potential exposed secret",
                severity="high", confidence="medium", cwe=798,
                message="Potential credential exposure. The matching value is omitted.",
                line=item["StartLine"], col=(
                    item["StartColumn"] - 1 if type(item.get("StartColumn")) is int and item["StartColumn"] > 0 else None
                ),
            ))
        return findings

    def _audit(self, manifest: Manifest, relative: str) -> tuple[list[Finding], int, list[dict]]:
        pins, skipped = manifest.pins, manifest.audit_skipped
        if not pins:
            return [], skipped, []
        # Only rewritten, strict name==version entries reach pip-audit. The scanner
        # never sees the original manifest, includes, URLs, or project directory.
        with tempfile.TemporaryDirectory(prefix="sentinel-audit-") as directory:
            requirements = Path(directory) / "requirements.txt"
            requirements.write_text("".join(f"{name}=={version}\n" for name, version in pins), encoding="ascii")
            env = {key: value for key, value in os.environ.items() if not key.startswith("PIP_AUDIT_")}
            result = self._report("pip-audit", [
                sys.executable, "-I", "-m", "pip_audit", "--no-deps", "--disable-pip",
                "--format", "json", "--desc", "off", "--progress-spinner", "off",
                "--vulnerability-service", "pypi", "--timeout", "5", "-r", str(requirements),
            ], allowed=(0, 1), env=env)
        if not isinstance(result.get("dependencies"), list):
            raise ValueError("invalid dependency report")
        findings = []
        seen = set()
        inventory = []
        for dependency in result["dependencies"]:
            key = (package_name(dependency["name"]), dependency.get("version"))
            if key not in pins or "skip_reason" in dependency:
                continue
            identifiers = []
            checked = True
            for advisory in dependency["vulns"]:
                identifier = advisory["id"]
                if not isinstance(identifier, str) or len(identifier) > 64 or not ADVISORY_ID.fullmatch(identifier):
                    skipped += 1
                    checked = False
                    continue
                identifiers.append(identifier)
                versions = advisory.get("fix_versions")
                fixed = [version for version in versions[:8] if isinstance(version, str) and len(version) <= 128
                         and FIX_VERSION.fullmatch(version)] if isinstance(versions, list) else []
                message = f"{key[0]} {key[1]} matches advisory {identifier}."
                if fixed:
                    message += " Advisory lists fixed versions: " + ", ".join(dict.fromkeys(fixed)) + "."
                findings.append(Finding(
                    path=relative, ruleId="PA-" + identifier, ruleName="Dependency advisory",
                    severity="undefined", confidence="high", cwe=None, line=pins[key],
                    message=message,
                ))
            seen.add(key)
            unique = sorted(set(identifiers))
            if len(unique) > 32:
                checked = False
                skipped += 1
            inventory.append({"name": key[0], "version": key[1], "complete": checked, "ids": unique[:32]})
        return findings, skipped + len(pins.keys() - seen), inventory
