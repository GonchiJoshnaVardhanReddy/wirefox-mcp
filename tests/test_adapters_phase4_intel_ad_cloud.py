"""Offline fixture tests for Phase 4 Intel extensions, Active Directory and Cloud adapters."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

import pytest
import respx
from httpx import Response

from wirefox.core.config import Settings
from wirefox.core.context import ExecutionContext
from wirefox.core.errors import InputValidationError
from wirefox.core.process_manager import CommandOutput
from wirefox.integrations.adapters.ad_security import (
    BloodHoundPythonAdapter,
    Enum4linuxNgAdapter,
    LdapSearchAdapter,
    SharpHoundAdapter,
    SmbClientAdapter,
    SmbMapAdapter,
)
from wirefox.integrations.adapters.cloud_security import (
    AzureHoundAdapter,
    CloudSplainingAdapter,
    GcpBucketBruteAdapter,
    MicroBurstAdapter,
    RoadtoolsAdapter,
    SteampipeAdapter,
)
from wirefox.integrations.adapters.passive_api import GithubCodeAdapter
from wirefox.integrations.adapters.vuln_local import SearchSploitAdapter
from wirefox.integrations.catalogue import build_registry
from wirefox.integrations.http import HttpClient
from wirefox.schemas.common import ToolState
from wirefox.schemas.scopes import Engagement, ScopeDecision


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _write_bh_zip(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(
            "users.json",
            json.dumps(
                {
                    "meta": {"type": "users"},
                    "data": [{"Properties": {"name": "ALICE@CORP.LOCAL", "domain": "CORP.LOCAL"}}],
                }
            ),
        )
        zf.writestr(
            "groups.json",
            json.dumps(
                {
                    "meta": {"type": "groups"},
                    "data": [{"Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL", "domain": "CORP.LOCAL"}}],
                }
            ),
        )


def _ctx(
    settings: Settings,
    engagement: Engagement,
    tool: str,
    operation: str,
    target: str,
    workdir: Path,
    *,
    kind: str = "other",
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


async def test_phase4_missing_binaries(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: None)
    registry = build_registry(settings)
    try:
        for key in (
            "sharphound",
            "bloodhound_python",
            "enum4linux_ng",
            "ldapsearch",
            "smbmap",
            "smbclient",
            "cloudsplaining",
            "steampipe",
            "roadtools",
            "azurehound",
            "gcpbucketbrute",
            "microburst",
        ):
            assert (await registry.status(key, refresh=True)).status is ToolState.NOT_INSTALLED
    finally:
        await registry.close()


async def test_searchsploit_and_github_advisory_extensions(
    settings: Settings, engagement: Engagement, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")

    class _SsRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            return CommandOutput(
                argv=argv,
                returncode=0,
                stdout=json.dumps(
                    {
                        "RESULTS_EXPLOIT": [
                            {
                                "Title": "Example CVE-2024-1234 PoC",
                                "EDB-ID": "51234",
                                "Type": "webapps",
                                "Platform": "multiple",
                                "URL": "https://www.exploit-db.com/exploits/51234",
                            }
                        ]
                    }
                ),
                stderr="",
                duration_ms=5,
            )

    ss = SearchSploitAdapter(settings, runner=_SsRunner())
    cve_out = await ss.execute(_ctx(settings, engagement, "searchsploit", "cve_search", "CVE-2024-1234", tmp_path / "ss1"))
    assert any(i.type == "exploit_reference" and "51234" in i.value for i in cve_out.items)
    meta_out = await ss.execute(_ctx(settings, engagement, "searchsploit", "exploit_metadata", "EDB-51234", tmp_path / "ss2"))
    assert len(meta_out.items) >= 1

    gh_settings = settings.model_copy(update={"github_token": "ghp_dummy_token_1234567890"})
    http = HttpClient(gh_settings)
    gh = GithubCodeAdapter(gh_settings, http=http)
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://api.github.com/advisories/GHSA-1111-2222-3333").mock(
            return_value=Response(
                200,
                json={
                    "ghsa_id": "GHSA-1111-2222-3333",
                    "cve_id": "CVE-2024-5678",
                    "severity": "high",
                    "summary": "Deserialization flaw",
                    "cvss": {"score": 8.2, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"},
                    "cwes": [{"cwe_id": "CWE-502"}],
                    "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "demo"}, "vulnerable_version_range": "< 1.2"}],
                },
            )
        )
        mock.get("https://api.github.com/advisories").mock(
            return_value=Response(
                200,
                json=[{"ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": "CVE-2024-5678", "summary": "Advisory"}],
            )
        )
        out_lookup = await gh.execute(
            _ctx(gh_settings, engagement, "github", "advisory_lookup", "GHSA-1111-2222-3333", tmp_path / "gh1")
        )
        assert any(i.type == "cve" and i.value == "CVE-2024-5678" for i in out_lookup.items)
        out_search = await gh.execute(
            _ctx(gh_settings, engagement, "github", "advisory_search", "pip:demo@1.0", tmp_path / "gh2", kind="package")
        )
        assert any(i.type == "vulnerability" for i in out_search.items)
    await http.close()


async def test_phase4_ad_adapters(
    settings: Settings, engagement: Engagement, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")

    class _BhRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            out_dir = Path(argv[argv.index("--outputdirectory") + 1]) if "--outputdirectory" in argv else kwargs["cwd"]
            _write_bh_zip(out_dir / "sharphound.zip")
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    sh = SharpHoundAdapter(settings, runner=_BhRunner())
    assert sh.spec.operations["ad_collection"].requires_approval is True
    sh_out = await sh.execute(_ctx(settings, engagement, "sharphound", "ad_collection", "corp.local", tmp_path / "sh", kind="ad_domain"))
    assert len(sh_out.artifacts) == 1
    assert any(i.type == "ad_account" for i in sh_out.items)

    bh_py = BloodHoundPythonAdapter(settings, runner=_BhRunner())
    assert bh_py.spec.operations["ad_collection"].requires_approval is True
    bh_out = await bh_py.execute(_ctx(settings, engagement, "bloodhound_python", "ad_collection", "corp.local", tmp_path / "bh", kind="ad_domain"))
    assert len(bh_out.artifacts) == 1

    # enum4linux-ng
    class _E4Runner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            prefix = argv[argv.index("-oJ") + 1]
            _write_text(
                Path(f"{prefix}.json"),
                json.dumps(
                    {
                        "os_info": {"domain": "CORP.LOCAL"},
                        "users": {"1001": {"username": "bob", "rid": "1001"}},
                        "groups": {"512": {"groupname": "Domain Admins", "type": "domain"}},
                        "shares": {"SYSVOL": {"access": "READ"}},
                    }
                ),
            )
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    e4_out = await Enum4linuxNgAdapter(settings, runner=_E4Runner()).execute(
        _ctx(settings, engagement, "enum4linux_ng", "smb_ldap_enum", "203.0.113.10", tmp_path / "e4", kind="ip")
    )
    assert any(i.type == "ad_account" and i.value == "bob" for i in e4_out.items)

    # ldapsearch LDIF
    class _LdapRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            return CommandOutput(
                argv=argv,
                returncode=0,
                stdout="dn: CN=DC01,CN=Computers,DC=corp,DC=local\nobjectClass: computer\ndNSHostName: dc01.corp.local\n\n",
                stderr="",
                duration_ms=5,
            )

    ld_out = await LdapSearchAdapter(settings, runner=_LdapRunner()).execute(
        _ctx(settings, engagement, "ldapsearch", "ldap_query", "corp.local", tmp_path / "ld", kind="ad_domain")
    )
    assert ld_out.items[0].type == "ad_computer"

    # smbmap & smbclient
    class _SmbRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            if Path(argv[0]).name == "smbmap":
                return CommandOutput(argv=argv, returncode=0, stdout="Public    READ, WRITE    Open share\n", stderr="", duration_ms=5)
            return CommandOutput(argv=argv, returncode=0, stdout="        Sharename       Type      Comment\n        NETLOGON        Disk      Logon scripts\n", stderr="", duration_ms=5)

    sm_out = await SmbMapAdapter(settings, runner=_SmbRunner()).execute(
        _ctx(settings, engagement, "smbmap", "share_enum", "203.0.113.10", tmp_path / "sm", kind="ip")
    )
    assert len(sm_out.findings) == 1
    sc_out = await SmbClientAdapter(settings, runner=_SmbRunner()).execute(
        _ctx(settings, engagement, "smbclient", "share_list", "203.0.113.10", tmp_path / "sc", kind="ip")
    )
    assert len(sc_out.items) == 1


async def test_phase4_cloud_adapters_and_safety_guards(
    settings: Settings, engagement: Engagement, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    policy_file = tmp_path / "iam.json"
    _write_text(policy_file, "{}")

    class _CloudRunner:
        async def run(self, argv: list[str], **kwargs: Any) -> CommandOutput:
            exe = Path(argv[0]).name
            if exe == "cloudsplaining":
                out_dir = Path(argv[argv.index("--output") + 1])
                _write_text(
                    out_dir / "iam-findings.json",
                    json.dumps(
                        {
                            "users": {"alice": {"arn": "arn:aws:iam::123:user/alice"}},
                            "inline_policies": {
                                "p1": {
                                    "PolicyName": "AdminInline",
                                    "Arn": "arn:aws:iam::123:policy/AdminInline",
                                    "PrivilegeEscalation": ["iam:PassRole"],
                                }
                            },
                        }
                    ),
                )
            elif exe == "steampipe":
                if "check" in argv:
                    _write_text(
                        Path(argv[argv.index("--export") + 1]),
                        json.dumps({"groups": [{"controls": [{"control_id": "c1", "title": "S3 public", "severity": "high", "results": [{"status": "alarm", "resource": "arn:aws:s3:::pub", "reason": "public"}]}]}]}),
                    )
                else:
                    return CommandOutput(argv=argv, returncode=0, stdout=json.dumps([{"arn": "arn:aws:s3:::bucket"}]), stderr="", duration_ms=5)
            elif exe == "roadrecon":
                _write_text(kwargs["cwd"] / "roadrecon.json", json.dumps({"users": [{"userPrincipalName": "u@tenant.onmicrosoft.com"}]}))
            elif exe == "azurehound":
                _write_text(Path(argv[argv.index("-o") + 1]), json.dumps({"data": [{"kind": "AZUser", "data": {"displayName": "Alice"}}]}))
            elif exe == "gcpbucketbrute":
                _write_text(Path(argv[argv.index("-o") + 1]), json.dumps({"acme-public": {"permissions": ["storage.objects.list"]}}))
            elif exe == "pwsh":
                return CommandOutput(argv=argv, returncode=0, stdout=json.dumps([{"Domain": "tenant.onmicrosoft.com"}]), stderr="", duration_ms=5)
            return CommandOutput(argv=argv, returncode=0, stdout="", stderr="", duration_ms=5)

    runner = _CloudRunner()
    assert len((await CloudSplainingAdapter(settings, runner=runner).execute(_ctx(settings, engagement, "cloudsplaining", "iam_scan", str(policy_file), tmp_path / "cs", kind="path"))).findings) == 1

    st = SteampipeAdapter(settings, runner=runner)
    with pytest.raises(InputValidationError, match="read-only SELECT"):
        st.build_argv(_ctx(settings, engagement, "steampipe", "cloud_query", "aws:123", tmp_path / "sp_bad", kind="account", params={"query": "DELETE FROM aws_s3_bucket"}))
    assert len((await st.execute(_ctx(settings, engagement, "steampipe", "cloud_query", "aws:123", tmp_path / "sp1", kind="account", params={"query": "SELECT arn FROM aws_s3_bucket"}))).items) == 1
    assert len((await st.execute(_ctx(settings, engagement, "steampipe", "compliance_check", "aws:123", tmp_path / "sp2", kind="account", params={"benchmark": "aws_compliance.benchmark.cis_v200"}))).findings) == 1

    assert len((await RoadtoolsAdapter(settings, runner=runner).execute(_ctx(settings, engagement, "roadtools", "entra_gather", "azure:t1", tmp_path / "rt", kind="cloud_tenant"))).items) == 2
    assert len((await AzureHoundAdapter(settings, runner=runner).execute(_ctx(settings, engagement, "azurehound", "azure_collect", "azure:t1", tmp_path / "az", kind="cloud_tenant"))).artifacts) == 1
    assert len((await GcpBucketBruteAdapter(settings, runner=runner).execute(_ctx(settings, engagement, "gcpbucketbrute", "bucket_enum", "acme", tmp_path / "gcp", kind="other"))).findings) == 1

    mb = MicroBurstAdapter(settings, runner=runner)
    with pytest.raises(InputValidationError, match="allowlist"):
        mb.build_argv(_ctx(settings, engagement, "microburst", "azure_enum", "azure:t1", tmp_path / "mb_bad", kind="cloud_tenant", params={"cmdlet": "Invoke-Expression"}))
    assert len((await mb.execute(_ctx(settings, engagement, "microburst", "azure_enum", "azure:t1", tmp_path / "mb_ok", kind="cloud_tenant"))).items) == 1
