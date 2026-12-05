"""Comprehensive offline fixture tests for Phase 1 supply-chain, code, IaC and TLS adapters."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import respx
from httpx import Response

from wirefox.core.approval import ApprovalService
from wirefox.core.audit import AuditService
from wirefox.core.config import Settings
from wirefox.core.context import ExecutionContext
from wirefox.core.engagement import create_engagement
from wirefox.core.errors import ConfigurationError, ExecutionTimeoutError, InputValidationError
from wirefox.core.evidence import EvidenceStore
from wirefox.core.execution import ExecutionService
from wirefox.core.process_manager import CommandOutput, ProcessManager
from wirefox.core.registry import IntegrationRegistry
from wirefox.core.scope import ScopeEngine
from wirefox.core.workflows import WorkflowService
from wirefox.integrations.adapters.code_security import (
    BanditAdapter,
    BrakemanAdapter,
    CodeQLAdapter,
    DetectSecretsAdapter,
    GosecAdapter,
    OpenSSFScorecardAdapter,
    TruffleHogAdapter,
)
from wirefox.integrations.adapters.iac_k8s import (
    CheckovAdapter,
    KicsAdapter,
    KubescapeAdapter,
    LynisAdapter,
)
from wirefox.integrations.adapters.intel import OsvApiAdapter
from wirefox.integrations.adapters.supply_chain import (
    DependencyCheckAdapter,
    DockleAdapter,
    GrypeAdapter,
    OsvScannerAdapter,
    SyftAdapter,
)
from wirefox.integrations.adapters.vuln_web import SslyzeAdapter
from wirefox.integrations.catalogue import build_registry
from wirefox.integrations.http import HttpClient
from wirefox.schemas.common import ToolState
from wirefox.schemas.scopes import Engagement, ScopeDecision
from wirefox.storage.db import SqlAlchemyStore
from wirefox.storage.graph import GraphService


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def _write_text(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")


def _ctx(
    settings: Settings,
    engagement: Engagement,
    tool: str,
    operation: str,
    target: str,
    workdir: Path,
    *,
    kind: str = "path",
    params: dict[str, Any] | None = None,
) -> ExecutionContext:
    workdir.mkdir(parents=True, exist_ok=True)
    return ExecutionContext(
        settings=settings,
        engagement=engagement,
        scope_decision=ScopeDecision(
            allowed=True,
            reason="ok",
            engagement_id=engagement.id,
            normalized_target=target,
            target_kind=kind,
        ),
        tool=tool,
        operation=operation,
        target=target,
        normalized_target=target,
        params=params or {},
        scan_id=f"scan_{tool}_{operation}",
        workdir=workdir,
        runner=None,
        http=None,
    )


def _sarif_doc(rule_id: str, uri: str, line: int, score: str = "8.1") -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Scanner",
                        "rules": [
                            {
                                "id": rule_id,
                                "name": rule_id,
                                "shortDescription": {"text": f"Rule {rule_id}"},
                                "properties": {
                                    "security-severity": score,
                                    "tags": ["security", "CWE-79"],
                                },
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": rule_id,
                        "level": "error",
                        "message": {"text": "Issue found"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": uri},
                                    "region": {"startLine": line},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }


async def test_phase1_cli_missing_binary_and_version_check(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: None)
    registry = build_registry(settings)
    try:
        for key in (
            "syft",
            "grype",
            "osv_scanner",
            "dependency_check",
            "dockle",
            "codeql",
            "bandit",
            "gosec",
            "brakeman",
            "detect_secrets",
            "trufflehog",
            "openssf_scorecard",
            "checkov",
            "kics",
            "kubescape",
            "lynis",
            "sslyze",
        ):
            report = await registry.status(key, refresh=True)
            assert report.status is ToolState.NOT_INSTALLED
    finally:
        await registry.close()

    class _FakeRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            return CommandOutput(argv=argv, returncode=0, stdout="syft 1.18.0\n", stderr="", duration_ms=5)

    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    adapter = SyftAdapter(settings, runner=_FakeRunner())
    ok, reason, version = await adapter.health_check(deep=True)
    assert ok is True
    assert "syft 1.18.0" in (version or "")


async def test_syft_grype_osv_scanner_depcheck_dockle(
    settings: Settings, engagement: Engagement, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    repo = tmp_path / "app"
    repo.mkdir()

    # Syft CycloneDX + SPDX
    class _SyftRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            out_arg = [part for part in argv if "=" in part and "sbom.json" in part][0]
            _write_json(
                Path(out_arg.split("=", 1)[1]),
                {
                    "bomFormat": "CycloneDX",
                    "components": [
                        {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0", "type": "library"}
                    ],
                },
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=10)

    syft = SyftAdapter(settings, runner=_SyftRunner())
    syft_out = await syft.execute(_ctx(settings, engagement, "syft", "dir_sbom", str(repo), tmp_path / "w1"))
    assert syft_out.artifacts[0].filename == "sbom.cyclonedx.json"
    assert syft_out.items[0].type == "sbom_package"

    # Grype
    class _GrypeRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_json(
                Path(argv[argv.index("--file") + 1]),
                {
                    "matches": [
                        {
                            "vulnerability": {
                                "id": "CVE-2024-9999",
                                "severity": "High",
                                "description": "Test vuln",
                                "cvss": [{"metrics": {"baseScore": 7.5}, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
                                "fix": {"versions": ["2.32.0"]},
                            },
                            "artifact": {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0"},
                        }
                    ]
                },
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=10)

    grype = GrypeAdapter(settings, runner=_GrypeRunner())
    grype_out = await grype.execute(_ctx(settings, engagement, "grype", "dir_scan", str(repo), tmp_path / "w2"))
    assert len(grype_out.findings) == 1
    assert grype_out.findings[0].cve_ids == ["CVE-2024-9999"]
    assert grype_out.findings[0].cvss_score == 7.5

    # OSV-Scanner
    class _OsvRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_json(
                Path(argv[argv.index("--output") + 1]),
                {
                    "results": [
                        {
                            "source": {"path": "requirements.txt"},
                            "packages": [
                                {
                                    "package": {"name": "urllib3", "version": "1.26.0", "ecosystem": "PyPI"},
                                    "vulnerabilities": [
                                        {"id": "GHSA-1234", "aliases": ["CVE-2023-45803"], "summary": "Cookie leak"}
                                    ],
                                }
                            ],
                        }
                    ]
                },
            )
            return CommandOutput(argv=argv, returncode=1, stdout="", stderr="", duration_ms=10)

    osv_scan = OsvScannerAdapter(settings, runner=_OsvRunner())
    osv_out = await osv_scan.execute(_ctx(settings, engagement, "osv_scanner", "dependency_scan", str(repo), tmp_path / "w3"))
    assert len(osv_out.findings) == 1
    assert osv_out.findings[0].cve_ids == ["CVE-2023-45803"]

    # Dependency-Check
    class _DepCheckRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_json(
                Path(argv[argv.index("--out") + 1]) / "dependency-check-report.json",
                {
                    "dependencies": [
                        {
                            "fileName": "log4j-core-2.14.1.jar",
                            "filePath": "/app/lib/log4j-core-2.14.1.jar",
                            "vulnerabilities": [
                                {
                                    "name": "CVE-2021-44228",
                                    "severity": "CRITICAL",
                                    "description": "Log4Shell",
                                    "cvssv3": {"baseScore": 10.0},
                                    "cwes": ["CWE-502"],
                                }
                            ],
                        }
                    ]
                },
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=10)

    depcheck = DependencyCheckAdapter(settings, runner=_DepCheckRunner())
    dc_out = await depcheck.execute(_ctx(settings, engagement, "dependency_check", "dependency_scan", str(repo), tmp_path / "w4"))
    assert len(dc_out.findings) == 1
    assert dc_out.findings[0].severity.value == "critical"

    # Dockle
    class _DockleRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_json(
                Path(argv[argv.index("-o") + 1]),
                {
                    "details": [
                        {"code": "CIS-DI-0001", "title": "Create a user for the container", "level": "WARN", "alerts": ["Last user should not be root"]},
                        {"code": "CIS-DI-0005", "title": "Enable Content trust", "level": "PASS", "alerts": []},
                    ]
                },
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=10)

    dockle = DockleAdapter(settings, runner=_DockleRunner())
    dockle_out = await dockle.execute(
        _ctx(settings, engagement, "dockle", "image_audit", "alpine:3.19", tmp_path / "w5", kind="image")
    )
    assert len(dockle_out.findings) == 1
    assert "CIS-DI-0001" in dockle_out.findings[0].title


async def test_osv_api_adapter(settings: Settings, engagement: Engagement, tmp_path: Path) -> None:
    http = HttpClient(settings)
    adapter = OsvApiAdapter(settings, http=http)
    with respx.mock(assert_all_called=True) as mock:
        mock.post("https://api.osv.dev/v1/query").mock(
            return_value=Response(
                200,
                json={
                    "vulns": [
                        {
                            "id": "PYSEC-2023-1",
                            "aliases": ["CVE-2023-32681"],
                            "summary": "Proxy-Authorization leak",
                            "database_specific": {"severity": "MODERATE"},
                        }
                    ]
                },
            )
        )
        mock.get("https://api.osv.dev/v1/vulns/GHSA-xxxx-yyyy-zzzz").mock(
            return_value=Response(200, json={"id": "GHSA-xxxx-yyyy-zzzz", "aliases": ["CVE-2024-0001"]})
        )
        out_pkg = await adapter.execute(
            _ctx(settings, engagement, "osv", "package_query", "PyPI:requests@2.30.0", tmp_path / "o1", kind="package")
        )
        assert any(item.value == "CVE-2023-32681" for item in out_pkg.items)

        out_vuln = await adapter.execute(
            _ctx(settings, engagement, "osv", "vuln_lookup", "GHSA-xxxx-yyyy-zzzz", tmp_path / "o2", kind="other")
        )
        assert any(item.value == "CVE-2024-0001" for item in out_vuln.items)
    await http.close()


async def test_code_security_and_secret_redaction(
    settings: Settings, engagement: Engagement, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    repo = tmp_path / "repo"
    repo.mkdir()

    # CodeQL multi-step
    class _CodeqlRunner:
        def __init__(self) -> None:
            self.calls: list[list[str]] = []

        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            self.calls.append(argv)
            if "analyze" in argv:
                out_arg = [a for a in argv if a.startswith("--output=")][0]
                _write_json(Path(out_arg.split("=", 1)[1]), _sarif_doc("py/xss", "app.py", 12))
            return CommandOutput(argv=argv, returncode=0, stdout="secret code snippet", stderr="", duration_ms=5)

    cql_runner = _CodeqlRunner()
    cql = CodeQLAdapter(settings, runner=cql_runner)
    cql_out = await cql.execute(_ctx(settings, engagement, "codeql", "sast_scan", str(repo), tmp_path / "cql"))
    assert len(cql_runner.calls) == 2
    assert len(cql_out.findings) == 1
    assert "withheld by adapter policy" in cql_out.raw_stdout
    assert "secret code snippet" not in cql_out.raw_stdout

    with pytest.raises(InputValidationError):
        cql.build_commands(_ctx(settings, engagement, "codeql", "sast_scan", str(repo), tmp_path / "cql_bad", params={"language": "brainfuck"}))

    # Bandit
    class _BanditRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_json(
                Path(argv[argv.index("-o") + 1]),
                {
                    "results": [
                        {
                            "test_id": "B105",
                            "test_name": "hardcoded_password_string",
                            "issue_severity": "LOW",
                            "issue_confidence": "MEDIUM",
                            "issue_cwe": {"id": 259},
                            "filename": "auth.py",
                            "line_number": 9,
                            "issue_text": "Possible hardcoded password",
                        }
                    ]
                },
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    bandit = BanditAdapter(settings, runner=_BanditRunner())
    b_out = await bandit.execute(_ctx(settings, engagement, "bandit", "sast_scan", str(repo), tmp_path / "ban"))
    assert b_out.findings[0].cwe_ids == ["CWE-259"]
    assert b_out.findings[0].confidence == 0.5

    # Gosec
    class _GosecRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            out_arg = [a for a in argv if a.startswith("-out=")][0]
            _write_json(Path(out_arg.split("=", 1)[1]), _sarif_doc("G101", "main.go", 20))
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    gosec = GosecAdapter(settings, runner=_GosecRunner())
    g_out = await gosec.execute(_ctx(settings, engagement, "gosec", "sast_scan", str(repo), tmp_path / "gosec"))
    assert len(g_out.findings) == 1

    # Brakeman
    class _BrakemanRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_json(
                Path(argv[argv.index("-o") + 1]),
                {
                    "warnings": [
                        {
                            "warning_type": "SQL Injection",
                            "warning_code": 0,
                            "message": "Possible SQL injection",
                            "file": "app/controllers/users.rb",
                            "line": 14,
                            "confidence": "High",
                            "cwe_id": [89],
                        }
                    ]
                },
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    brakeman = BrakemanAdapter(settings, runner=_BrakemanRunner())
    br_out = await brakeman.execute(_ctx(settings, engagement, "brakeman", "sast_scan", str(repo), tmp_path / "br"))
    assert br_out.findings[0].cwe_ids == ["CWE-89"]

    # detect-secrets MUST NOT leak raw secret value
    class _DetectRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            return CommandOutput(
                argv=argv,
                returncode=0,
                stdout=json.dumps(
                    {
                        "results": {
                            "cfg.py": [
                                {
                                    "type": "AWS Access Key",
                                    "filename": "cfg.py",
                                    "hashed_secret": "abc123hashed",
                                    "line_number": 3,
                                    "raw_secret_should_not_appear": "AKIA1234567890ABCDEF",
                                }
                            ]
                        }
                    }
                ),
                stderr="",
                duration_ms=5,
            )

    ds = DetectSecretsAdapter(settings, runner=_DetectRunner())
    ds_out = await ds.execute(_ctx(settings, engagement, "detect_secrets", "secret_scan", str(repo), tmp_path / "ds"))
    assert len(ds_out.findings) == 1
    assert "AKIA1234567890ABCDEF" not in ds_out.raw_stdout
    assert "AKIA1234567890ABCDEF" not in json.dumps(ds_out.findings[0].model_dump(mode="json"))

    # TruffleHog MUST NOT leak Raw/RawV2
    class _TruffleRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            return CommandOutput(
                argv=argv,
                returncode=0,
                stdout=json.dumps(
                    {
                        "DetectorName": "AWS",
                        "Verified": True,
                        "Raw": "AKIA_TOP_SECRET_VALUE",
                        "RawV2": "AKIA_TOP_SECRET_VALUE",
                        "SourceMetadata": {"Data": {"Filesystem": {"file": "env.txt", "line": 2}}},
                    }
                )
                + "\n",
                stderr="",
                duration_ms=5,
            )

    th = TruffleHogAdapter(settings, runner=_TruffleRunner())
    th_out = await th.execute(_ctx(settings, engagement, "trufflehog", "filesystem_scan", str(repo), tmp_path / "th"))
    assert len(th_out.findings) == 1
    assert "AKIA_TOP_SECRET_VALUE" not in th_out.raw_stdout
    assert "AKIA_TOP_SECRET_VALUE" not in json.dumps(th_out.findings[0].model_dump(mode="json"))

    # OpenSSF Scorecard
    configured = settings.model_copy(update={"github_token": "ghp_testtoken1234567890"})
    class _ScorecardRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            assert kwargs["env"]["GITHUB_AUTH_TOKEN"] == "ghp_testtoken1234567890"
            return CommandOutput(
                argv=argv,
                returncode=0,
                stdout=json.dumps(
                    {
                        "repo": {"name": "github.com/acme/app"},
                        "score": 4.5,
                        "checks": [
                            {"name": "Branch-Protection", "score": 1, "reason": "Not enabled"},
                            {"name": "License", "score": 10, "reason": "Detected"},
                        ],
                    }
                ),
                stderr="",
                duration_ms=5,
            )

    sc = OpenSSFScorecardAdapter(configured, runner=_ScorecardRunner())
    sc_out = await sc.execute(
        _ctx(configured, engagement, "openssf_scorecard", "repo_scorecard", "github.com/acme/app", tmp_path / "sc", kind="repository")
    )
    assert len(sc_out.findings) == 1
    with pytest.raises(ConfigurationError):
        OpenSSFScorecardAdapter(settings).build_argv(
            _ctx(settings, engagement, "openssf_scorecard", "repo_scorecard", "github.com/acme/app", tmp_path / "sc2", kind="repository")
        )


async def test_iac_k8s_lynis_and_sslyze(
    settings: Settings, engagement: Engagement, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    repo = tmp_path / "iac"
    repo.mkdir()

    # Checkov
    class _CheckovRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_json(
                Path(argv[argv.index("--output-file-path") + 1]) / "results_sarif.sarif",
                _sarif_doc("CKV_AWS_20", "main.tf", 5),
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    ckv = CheckovAdapter(settings, runner=_CheckovRunner())
    assert len((await ckv.execute(_ctx(settings, engagement, "checkov", "iac_scan", str(repo), tmp_path / "ckv"))).findings) == 1

    # KICS
    class _KicsRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_json(
                Path(argv[argv.index("-o") + 1]) / "results.sarif",
                _sarif_doc("KICS-001", "deploy.yaml", 8),
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    kics = KicsAdapter(settings, runner=_KicsRunner())
    assert len((await kics.execute(_ctx(settings, engagement, "kics", "iac_scan", str(repo), tmp_path / "kics"))).findings) == 1

    # Kubescape
    class _KubescapeRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_json(Path(argv[argv.index("--output") + 1]), _sarif_doc("C-0012", "pod.yaml", 1))
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    ks = KubescapeAdapter(settings, runner=_KubescapeRunner())
    assert ks.spec.operations["cluster_scan"].requires_approval is True
    assert ks.spec.operations["manifest_scan"].requires_approval is False
    assert len((await ks.execute(_ctx(settings, engagement, "kubescape", "manifest_scan", str(repo), tmp_path / "ks"))).findings) == 1

    # Lynis
    class _LynisRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            _write_text(
                Path(argv[argv.index("--report-file") + 1]),
                "hardening_index=68\nwarning[]=AUTH-9262|Weak PAM policy\nsuggestion[]=SSH-7408|Disable root SSH\n",
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    lynis = LynisAdapter(settings, runner=_LynisRunner())
    assert lynis.spec.operations["host_audit"].requires_approval is True
    ly_out = await lynis.execute(_ctx(settings, engagement, "lynis", "host_audit", "localhost", tmp_path / "ly", kind="other"))
    assert len(ly_out.findings) == 2
    assert ly_out.metadata["hardening_index"] == "68"

    # SSLyze + Timeout check
    class _SslyzeRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            out_arg = [a for a in argv if a.startswith("--json_out=")][0]
            _write_json(
                Path(out_arg.split("=", 1)[1]),
                {
                    "server_scan_results": [
                        {
                            "server_location": {"hostname": "example.com", "port": 443},
                            "scan_result": {
                                "tls_1_0_cipher_suites": {
                                    "result": {"accepted_cipher_suites": [{"cipher_suite": {"name": "TLS_RSA"}}]}
                                },
                                "heartbleed": {"result": {"is_vulnerable_to_heartbleed": True}},
                            },
                        }
                    ]
                },
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    sslyze = SslyzeAdapter(settings, runner=_SslyzeRunner())
    ssl_out = await sslyze.execute(_ctx(settings, engagement, "sslyze", "tls_assessment", "https://example.com", tmp_path / "ssl", kind="url"))
    assert len(ssl_out.findings) == 2

    class _TimeoutRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            raise ExecutionTimeoutError("timed out")

    with pytest.raises(ExecutionTimeoutError):
        await SslyzeAdapter(settings, runner=_TimeoutRunner()).execute(
            _ctx(settings, engagement, "sslyze", "tls_assessment", "example.com", tmp_path / "ssl_to", kind="domain")
        )


async def test_sbom_supply_chain_workflow_verifies_sha256_and_runs_grype(
    settings: Settings, store: SqlAlchemyStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    repo = tmp_path / "project"
    repo.mkdir()
    engagement = await create_engagement(
        store,
        organization="SBOM Corp",
        authorized_targets={"path": [str(repo)]},
    )

    class _PipelineRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            exe = Path(argv[0]).name
            if exe == "syft":
                out_arg = [part for part in argv if "=" in part and "sbom.json" in part][0]
                _write_json(
                    Path(out_arg.split("=", 1)[1]),
                    {"bomFormat": "CycloneDX", "components": [{"name": "flask", "version": "2.0.0"}]},
                )
                return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)
            if exe == "grype":
                assert any(part.startswith("sbom:") and part.endswith("input.sbom.json") for part in argv)
                _write_json(
                    Path(argv[argv.index("--file") + 1]),
                    {
                        "matches": [
                            {
                                "vulnerability": {"id": "CVE-2023-30861", "severity": "High"},
                                "artifact": {"name": "flask", "version": "2.0.0"},
                            }
                        ]
                    },
                )
                return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)
            if exe == "osv-scanner":
                _write_json(Path(argv[argv.index("--output") + 1]), {"results": []})
                return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)
            if exe == "detect-secrets":
                return CommandOutput(argv=argv, returncode=0, stdout=json.dumps({"results": {}}), stderr="", duration_ms=5)
            return CommandOutput(argv=argv, returncode=0, stdout="1.0.0", stderr="", duration_ms=5)

    runner = _PipelineRunner()
    registry: IntegrationRegistry = build_registry(settings, runner=runner)
    try:
        evidence = EvidenceStore(settings)
        scope = ScopeEngine(settings, store)
        approvals = ApprovalService(settings, store)
        execution = ExecutionService(
            settings=settings,
            store=store,
            registry=registry,
            scope=scope,
            approvals=approvals,
            evidence=evidence,
            audit=AuditService(store),
            graph=GraphService(settings),
            runner=runner,
            http=None,
        )
        workflows = WorkflowService(settings, store, registry, execution, approvals)
        run = await workflows.start(
            engagement_id=engagement.id,
            name="sbom_supply_chain",
            target=str(repo),
        )
        task = workflows._tasks.get(run.id)
        if task is not None:
            await task
        finished = await workflows.status(run.id)
        assert finished.status.value == "completed"
        assert "sbom_evidence_id" in finished.context
        findings = await store.list_findings(engagement.id)
        assert any("CVE-2023-30861" in f.cve_ids for f in findings)
    finally:
        await registry.close()


async def test_kubescape_cluster_requires_approval(
    settings: Settings, store: SqlAlchemyStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    engagement = await create_engagement(
        store,
        organization="K8s Corp",
        authorized_targets={"cluster": ["prod-eks"]},
    )
    registry = build_registry(settings, runner=ProcessManager(settings))
    try:
        execution = ExecutionService(
            settings=settings,
            store=store,
            registry=registry,
            scope=ScopeEngine(settings, store),
            approvals=ApprovalService(settings, store),
            evidence=EvidenceStore(settings),
            audit=AuditService(store),
            graph=GraphService(settings),
            runner=ProcessManager(settings),
            http=None,
        )
        res = await execution.execute(
            tool="kubescape",
            operation="cluster_scan",
            target="prod-eks",
            engagement_id=engagement.id,
            kind_hint="cluster",
        )
        assert res.success is False
        assert res.metadata["error_code"] == "APPROVAL_REQUIRED"
    finally:
        await registry.close()
