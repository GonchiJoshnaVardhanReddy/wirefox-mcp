"""Source-code SAST, secret-scanning and repository posture adapters."""

from __future__ import annotations

import re
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import ConfigurationError, InputValidationError
from wirefox.core.normalizer import normalize_severity
from wirefox.core.permissions import SOURCE_SCAN
from wirefox.integrations.adapters._util import (
    bounded_int,
    parse_json_document,
    parse_json_flexible,
    parse_json_lines,
    safe_float,
    safe_int,
    validated_local_path,
)
from wirefox.integrations.base import AdapterOutput, Artifact, OperationSpec, ToolSpec
from wirefox.integrations.cli import CLIAdapter, MultiStepCLIAdapter
from wirefox.integrations.sarif import parse_sarif, sarif_to_findings
from wirefox.schemas.common import SafetyClass

_CODEQL_LANGUAGES = frozenset(
    {
        "python",
        "javascript",
        "typescript",
        "javascript-typescript",
        "java",
        "java-kotlin",
        "go",
        "cpp",
        "c-cpp",
        "csharp",
        "ruby",
        "swift",
        "rust",
    }
)
_SUITE_RE = re.compile(r"^[A-Za-z0-9._:/][A-Za-z0-9._:/@-]{0,199}$")
_CONFIDENCE_LABELS = {"high": 0.85, "medium": 0.5, "low": 0.25}


class CodeQLAdapter(MultiStepCLIAdapter):
    retain_raw_output = False
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="codeql",
        name="CodeQL",
        module="code",
        description="Semantic code analysis via CodeQL database creation and SARIF query suites.",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="codeql",
        version_args=("version", "--format=terse"),
        install_hint="https://docs.github.com/en/code-security/codeql-cli",
        docs_url="https://codeql.github.com/docs/codeql-cli/",
        license="GitHub CodeQL Terms",
        verification="fixture_tested",
        target_kinds=("path",),
        required_runtime="CodeQL CLI + language extractor packs",
        operations={
            "sast_scan": OperationSpec(
                name="sast_scan",
                description="Build a CodeQL database and analyze it with SARIF 2.1.0 output; approval required.",
                method=SOURCE_SCAN,
                safety=SafetyClass.SENSITIVE,
                result_types=("finding", "code_reference", "cwe"),
                network=False,
                requires_approval=True,
                timeout_seconds=3600,
                target_kinds=("path",),
            )
        },
    )

    async def health_check(self, *, deep: bool = False) -> tuple[bool, str, str | None]:
        ok, reason, version = await super().health_check(deep=deep)
        if not ok or not deep or self.runner is None or not self.binary_path:
            return ok, reason, version
        try:
            pack_res = await self.runner.run(
                [self.binary_path, "resolve", "languages", "--format=json"],
                job_id="health:codeql:packs",
                timeout=10,
                max_output_bytes=64 * 1024,
            )
        except Exception:
            return ok, reason, version
        if pack_res.returncode == 0 and pack_res.stdout.strip():
            langs, errs = parse_json_document(pack_res.stdout)
            if not errs and isinstance(langs, dict) and not langs:
                self._last_health.update(
                    {
                        "dependencies_ok": False,
                        "missing_dependencies": ["CodeQL language extractor packs"],
                        "health_ok": False,
                        "compatible": True,
                    }
                )
                return False, "CodeQL CLI found, but no language extractor packs are installed", version
        return ok, reason, version

    def build_commands(self, ctx: ExecutionContext) -> list[list[str]]:
        source_root = validated_local_path(ctx.params.get("path") or ctx.normalized_target, require_dir=True)
        language = str(ctx.params.get("language") or "python").strip().lower()
        if language not in _CODEQL_LANGUAGES:
            raise InputValidationError(
                f"unsupported CodeQL language {language!r}; expected one of {sorted(_CODEQL_LANGUAGES)}"
            )
        suite = str(ctx.params.get("suite") or f"codeql/{language}-queries").strip()
        if not _SUITE_RE.match(suite):
            raise InputValidationError("invalid CodeQL query suite identifier")
        db_dir = ctx.workdir / "codeql-db"
        sarif_path = ctx.workdir / "codeql.sarif"
        binary = self.binary_path or "codeql"
        threads = str(bounded_int(ctx.params.get("threads"), "threads", default=2, minimum=1, maximum=8))
        return [
            [
                binary,
                "database",
                "create",
                str(db_dir),
                f"--language={language}",
                f"--source-root={source_root}",
                f"--threads={threads}",
                "--overwrite",
            ],
            [
                binary,
                "database",
                "analyze",
                str(db_dir),
                suite,
                "--format=sarif-latest",
                f"--output={sarif_path}",
                f"--threads={threads}",
            ],
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        sarif_path = ctx.workdir / "codeql.sarif"
        if not sarif_path.exists():
            return AdapterOutput(errors=["codeql did not produce codeql.sarif"])
        raw_bytes = sarif_path.read_bytes()
        payload, parse_errors = parse_json_document(raw_bytes.decode("utf-8", errors="replace"))
        if payload is None:
            return AdapterOutput(errors=parse_errors or ["malformed CodeQL SARIF output"])
        records, sarif_errors = parse_sarif(payload)
        items, findings = sarif_to_findings(ctx, records, "CodeQL")
        return AdapterOutput(
            items=items,
            findings=findings,
            artifacts=[Artifact(filename="codeql.sarif", data=raw_bytes, description="CodeQL SARIF report")],
            errors=[*parse_errors, *sarif_errors],
        )


class BanditAdapter(CLIAdapter):
    retain_raw_output = False
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="bandit",
        name="Bandit",
        module="code",
        description="Python AST-based static security analyzer with JSON output.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="bandit",
        version_args=("--version",),
        install_hint="pipx install bandit",
        docs_url="https://bandit.readthedocs.io/",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("path",),
        operations={
            "sast_scan": OperationSpec(
                name="sast_scan",
                description="Scan Python source directories for common security defects.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "code_reference", "cwe"),
                network=False,
                timeout_seconds=900,
                target_kinds=("path",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
        return [
            self.binary_path or "bandit",
            "-r",
            str(path),
            "-f",
            "json",
            "-o",
            str(ctx.workdir / "bandit.json"),
            "--exit-zero",
            "-q",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report_path = ctx.workdir / "bandit.json"
        raw = (
            report_path.read_text(encoding="utf-8", errors="replace")
            if report_path.exists()
            else output.stdout
        )
        payload, errors = parse_json_flexible(raw)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected Bandit JSON shape"])
        items = []
        findings = []
        for entry in (payload.get("results") or [])[:5000]:
            if not isinstance(entry, dict):
                continue
            test_id = str(entry.get("test_id") or "B000")
            test_name = str(entry.get("test_name") or test_id)
            filename = str(entry.get("filename") or ctx.normalized_target)
            line = safe_int(entry.get("line_number"))
            endpoint = f"{filename}:{line}" if line else filename
            cwe_id = (entry.get("issue_cwe") or {}).get("id")
            cwes = [f"CWE-{cwe_id}"] if cwe_id else []
            conf_label = str(entry.get("issue_confidence") or "").lower()
            confidence = _CONFIDENCE_LABELS.get(conf_label)
            items.append(
                ctx.item(
                    "code_reference",
                    endpoint,
                    "bandit",
                    confidence=confidence,
                    attributes={"test_id": test_id, "test_name": test_name, "severity": entry.get("issue_severity")},
                )
            )
            for cwe in cwes:
                items.append(ctx.item("cwe", cwe, "bandit", attributes={"test_id": test_id}))
            findings.append(
                ctx.finding(
                    title=f"Bandit {test_id}: {test_name}",
                    severity=normalize_severity(entry.get("issue_severity")),
                    description=str(entry.get("issue_text") or "")[:4000],
                    endpoint=endpoint,
                    cwe_ids=cwes,
                    confidence=confidence,
                    remediation=(entry.get("more_info") or None),
                    attributes={
                        "test_id": test_id,
                        "test_name": test_name,
                        "issue_confidence": entry.get("issue_confidence"),
                        "line_number": line,
                    },
                )
            )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class GosecAdapter(CLIAdapter):
    retain_raw_output = False
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="gosec",
        name="Gosec",
        module="code",
        description="Go source code security checker emitting SARIF 2.1.0.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="gosec",
        version_args=("-version",),
        install_hint="go install github.com/securego/gosec/v2/cmd/gosec@latest",
        docs_url="https://github.com/securego/gosec",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("path",),
        operations={
            "sast_scan": OperationSpec(
                name="sast_scan",
                description="Inspect Go source code using Gosec SARIF output.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "code_reference", "cwe"),
                network=False,
                timeout_seconds=900,
                target_kinds=("path",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
        target_arg = f"{path}/..." if path.is_dir() else str(path)
        return [
            self.binary_path or "gosec",
            "-fmt=sarif",
            f"-out={ctx.workdir / 'gosec.sarif'}",
            "-no-fail",
            "-quiet",
            target_arg,
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        sarif_path = ctx.workdir / "gosec.sarif"
        if not sarif_path.exists():
            return AdapterOutput(errors=["gosec did not produce gosec.sarif"])
        payload, parse_errors = parse_json_document(sarif_path.read_text(encoding="utf-8", errors="replace"))
        if payload is None:
            return AdapterOutput(errors=parse_errors or ["malformed Gosec SARIF output"])
        records, sarif_errors = parse_sarif(payload)
        items, findings = sarif_to_findings(ctx, records, "Gosec")
        return AdapterOutput(items=items, findings=findings, errors=[*parse_errors, *sarif_errors])


class BrakemanAdapter(CLIAdapter):
    retain_raw_output = False
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="brakeman",
        name="Brakeman",
        module="code",
        description="Static analysis security scanner for Ruby on Rails applications.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="brakeman",
        version_args=("--version",),
        install_hint="gem install brakeman",
        docs_url="https://brakemanscanner.org/docs/",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("path",),
        operations={
            "sast_scan": OperationSpec(
                name="sast_scan",
                description="Scan a Ruby on Rails codebase with JSON output.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "code_reference", "cwe"),
                network=False,
                timeout_seconds=900,
                target_kinds=("path",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
        return [
            self.binary_path or "brakeman",
            "-p",
            str(path),
            "-f",
            "json",
            "-o",
            str(ctx.workdir / "brakeman.json"),
            "--no-exit-on-warn",
            "--no-pager",
            "-q",
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report_path = ctx.workdir / "brakeman.json"
        if not report_path.exists():
            return AdapterOutput(errors=["brakeman did not produce brakeman.json"])
        payload, errors = parse_json_document(report_path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected Brakeman JSON shape"])

        items = []
        findings = []
        conf_to_sev = {"high": "high", "medium": "medium", "weak": "low"}
        conf_to_num = {"high": 0.85, "medium": 0.5, "weak": 0.25}
        for warn in (payload.get("warnings") or [])[:5000]:
            if not isinstance(warn, dict):
                continue
            warning_type = str(warn.get("warning_type") or "Brakeman warning")
            file_val = str(warn.get("file") or ctx.normalized_target)
            line = safe_int(warn.get("line"))
            endpoint = f"{file_val}:{line}" if line else file_val
            conf_label = str(warn.get("confidence") or "").lower()
            cwes = [f"CWE-{c}" for c in (warn.get("cwe_id") or []) if c]
            items.append(
                ctx.item(
                    "code_reference",
                    endpoint,
                    "brakeman",
                    confidence=conf_to_num.get(conf_label),
                    attributes={"warning_type": warning_type, "warning_code": warn.get("warning_code")},
                )
            )
            findings.append(
                ctx.finding(
                    title=f"Brakeman: {warning_type}",
                    severity=normalize_severity(conf_to_sev.get(conf_label, "unknown")),
                    description=str(warn.get("message") or "")[:4000],
                    endpoint=endpoint,
                    cwe_ids=cwes,
                    confidence=conf_to_num.get(conf_label),
                    remediation=str(warn.get("link") or "") or None,
                    attributes={
                        "warning_code": warn.get("warning_code"),
                        "check_name": warn.get("check_name"),
                        "confidence_label": warn.get("confidence"),
                    },
                )
            )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class DetectSecretsAdapter(CLIAdapter):
    retain_raw_output = False
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="detect_secrets",
        name="detect-secrets",
        module="code",
        description="Secret detection with hashed-only references; raw secret values are never retained.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="detect-secrets",
        version_args=("--version",),
        install_hint="pipx install detect-secrets",
        docs_url="https://github.com/Yelp/detect-secrets",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("path",),
        operations={
            "secret_scan": OperationSpec(
                name="secret_scan",
                description="Scan local files for potential secrets without persisting raw values.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "secret"),
                network=False,
                timeout_seconds=600,
                target_kinds=("path",),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
        return [self.binary_path or "detect-secrets", "scan", str(path)]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        payload, errors = parse_json_flexible(output.stdout)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected detect-secrets JSON shape"])
        items = []
        findings = []
        results = payload.get("results") or {}
        if isinstance(results, dict):
            for file_path, matches in results.items():
                if not isinstance(matches, list):
                    continue
                for match in matches[:200]:
                    if not isinstance(match, dict):
                        continue
                    secret_type = str(match.get("type") or "Secret")
                    line = safe_int(match.get("line_number"))
                    endpoint = f"{file_path}:{line}" if line else str(file_path)
                    hashed = str(match.get("hashed_secret") or "")[:64]
                    items.append(
                        ctx.item(
                            "secret",
                            f"{secret_type} in {endpoint}",
                            "detect_secrets",
                            attributes={
                                "type": secret_type,
                                "filename": file_path,
                                "line_number": line,
                                "hashed_secret": hashed,
                                "is_verified": match.get("is_verified"),
                            },
                        )
                    )
                    findings.append(
                        ctx.finding(
                            title=f"Potential secret ({secret_type})",
                            severity="unknown",
                            description=(
                                "detect-secrets flagged a candidate secret. Raw credential values are "
                                "withheld by policy; review the file/line reference and rotate if active."
                            ),
                            endpoint=endpoint,
                            attributes={
                                "type": secret_type,
                                "filename": file_path,
                                "line_number": line,
                                "hashed_secret": hashed,
                            },
                        )
                    )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class TruffleHogAdapter(CLIAdapter):
    retain_raw_output = False
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="trufflehog",
        name="TruffleHog",
        module="code",
        description="Credential and secret scanner for filesystems and git repositories with strict redaction.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="trufflehog",
        version_args=("--version",),
        install_hint="https://github.com/trufflesecurity/trufflehog#installation",
        docs_url="https://github.com/trufflesecurity/trufflehog",
        license="AGPL-3.0",
        verification="fixture_tested",
        target_kinds=("path", "repository"),
        operations={
            "filesystem_scan": OperationSpec(
                name="filesystem_scan",
                description="Scan a local directory for secrets without printing or storing raw credentials.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "secret"),
                network=False,
                timeout_seconds=900,
                target_kinds=("path",),
            ),
            "git_scan": OperationSpec(
                name="git_scan",
                description="Scan git commit history on an authorized local path or repository.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "secret"),
                network=False,
                timeout_seconds=1200,
                target_kinds=("path", "repository"),
            ),
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        binary = self.binary_path or "trufflehog"
        if ctx.operation == "filesystem_scan":
            path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
            return [binary, "filesystem", str(path), "--json", "--no-update", "--no-verification"]
        if ctx.params.get("verify"):
            raise InputValidationError("live secret verification is disabled during offline git_scan")
        if ctx.scope_decision.target_kind == "path" or ctx.params.get("path"):
            local_path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
            uri = f"file://{local_path}"
        else:
            raw_target = str(ctx.normalized_target).strip()
            if raw_target.startswith("-"):
                raise InputValidationError("repository target must not start with '-'")
            uri = f"https://{raw_target}" if "://" not in raw_target else raw_target
        return [binary, "git", uri, "--json", "--no-update", "--no-verification"]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        records, errors = parse_json_lines(output.stdout)
        items = []
        findings = []
        for record in records[:2000]:
            detector = str(record.get("DetectorName") or "secret-detector")
            verified = bool(record.get("Verified"))
            source_meta = (record.get("SourceMetadata") or {}).get("Data") or {}
            fs_meta = source_meta.get("Filesystem") or source_meta.get("Git") or {}
            file_val = str(fs_meta.get("file") or ctx.normalized_target)
            line = safe_int(fs_meta.get("line"))
            endpoint = f"{file_val}:{line}" if line else file_val
            # Never store Raw, RawV2, or Redacted secret strings from TruffleHog records.
            items.append(
                ctx.item(
                    "secret",
                    f"{detector} in {endpoint}",
                    "trufflehog",
                    attributes={
                        "detector": detector,
                        "verified": verified,
                        "file": file_val,
                        "line": line,
                        "commit": fs_meta.get("commit"),
                    },
                )
            )
            findings.append(
                ctx.finding(
                    title=f"TruffleHog secret match: {detector}",
                    severity="high" if verified else "unknown",
                    description=(
                        f"TruffleHog detector {detector} matched in {endpoint}. "
                        "Secret material is withheld by WireFox policy."
                    ),
                    endpoint=endpoint,
                    attributes={
                        "detector": detector,
                        "verified": verified,
                        "file": file_val,
                        "line": line,
                        "commit": fs_meta.get("commit"),
                    },
                )
            )
        return AdapterOutput(items=items, findings=findings, errors=errors)


class OpenSSFScorecardAdapter(CLIAdapter):
    scoped_path_params = (("path", "path"),)
    spec = ToolSpec(
        key="openssf_scorecard",
        name="OpenSSF Scorecard",
        module="code",
        description="Open-source security posture checks via OpenSSF Scorecard.",
        execution="cli",
        safety=SafetyClass.PASSIVE,
        binary="scorecard",
        version_args=("version",),
        install_hint="go install github.com/ossf/scorecard/v5@latest",
        docs_url="https://github.com/ossf/scorecard",
        license="Apache-2.0",
        verification="fixture_tested",
        target_kinds=("repository", "path"),
        operations={
            "repo_scorecard": OperationSpec(
                name="repo_scorecard",
                description="Run OpenSSF Scorecard against a repository (requires WIREFOX_GITHUB_TOKEN).",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "repository"),
                network=False,
                timeout_seconds=600,
                target_kinds=("repository",),
            ),
            "local_scorecard": OperationSpec(
                name="local_scorecard",
                description="Run OpenSSF Scorecard against an authorized local checkout.",
                method=SOURCE_SCAN,
                safety=SafetyClass.PASSIVE,
                result_types=("finding", "repository"),
                network=False,
                timeout_seconds=600,
                target_kinds=("path",),
            ),
        },
    )

    def build_env(self, ctx: ExecutionContext) -> dict[str, str] | None:
        env = dict(self.settings.tool_environment())
        token = self.settings.secret_value("github_token")
        if token:
            env["GITHUB_AUTH_TOKEN"] = token
        return env

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        binary = self.binary_path or "scorecard"
        if ctx.operation == "local_scorecard":
            path = validated_local_path(ctx.params.get("path") or ctx.normalized_target)
            return [binary, f"--local={path}", "--format=json"]
        if not self.settings.secret_value("github_token"):
            raise ConfigurationError(
                "OpenSSF Scorecard repository checks require WIREFOX_GITHUB_TOKEN"
            )
        repo_ref = str(ctx.normalized_target).strip()
        if not repo_ref or repo_ref.startswith("-") or any(c in repo_ref for c in ("\r", "\n", "\x00")):
            raise InputValidationError("invalid repository target for OpenSSF Scorecard")
        return [binary, f"--repo={repo_ref}", "--format=json"]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        payload, errors = parse_json_flexible(output.stdout)
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected Scorecard JSON shape"])

        repo_name = str((payload.get("repo") or {}).get("name") or ctx.normalized_target)
        overall = safe_float(payload.get("score"))
        items = [
            ctx.item(
                "repository",
                repo_name,
                "openssf_scorecard",
                attributes={"overall_score": overall, "date": payload.get("date")},
            )
        ]
        findings = []
        for check in payload.get("checks") or []:
            if not isinstance(check, dict):
                continue
            name = str(check.get("name") or "check")
            score = safe_float(check.get("score"))
            if score is None or score < 0 or score >= 7.0:
                continue
            severity = "high" if score < 3.0 else "medium"
            findings.append(
                ctx.finding(
                    title=f"Scorecard low score: {name} ({score}/10)",
                    severity=severity,
                    description=str(check.get("reason") or "")[:4000],
                    endpoint=repo_name,
                    remediation=str((check.get("documentation") or {}).get("url") or "") or None,
                    attributes={"check": name, "score": score, "details": check.get("details")},
                )
            )
        return AdapterOutput(
            items=items,
            findings=findings,
            errors=errors,
            metadata={"score": overall, "repo": repo_name},
        )
