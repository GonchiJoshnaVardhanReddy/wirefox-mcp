"""Active Directory and Windows assessment adapters (collection-only, approval-gated)."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import Any

from wirefox.core.context import ExecutionContext
from wirefox.core.errors import InputValidationError
from wirefox.core.permissions import AD_COLLECTION
from wirefox.core.sanitization import redact_text, redact_value
from wirefox.integrations.adapters._util import (
    bounded_int,
    parse_json_document,
    parse_ldif_records,
    validate_cli_token,
)
from wirefox.integrations.base import AdapterOutput, Artifact, OperationSpec, ToolSpec
from wirefox.integrations.cli import CLIAdapter
from wirefox.schemas.common import SafetyClass

_SAFE_BH_COLLECTIONS = frozenset({"DCOnly", "Default", "Group", "ACL", "Trusts", "GPOLocalGroup", "Container", "All"})
_SAFE_LDAP_DN = re.compile(r"^[A-Za-z0-9_=,.\s-]{1,300}$")
_SAFE_LDAP_FILTER = re.compile(r"^\([A-Za-z0-9_=*&|!().\s-]{1,300}\)$")
_BLOCKED_LDAP_ATTRS = frozenset(
    {
        "userpassword",
        "unicodepwd",
        "ntpwdhistory",
        "lmpwdhistory",
        "ms-mcs-admpwd",
        "mslaps-password",
        "mslaps-encryptedpassword",
        "unixuserpassword",
    }
)
_SMB_SHARE_LINE = re.compile(r"^\s*([^\s]+)\s+(Disk|IPC|Printer)\s*(.*)$", re.IGNORECASE)
_MAX_BH_ZIP_TOTAL_BYTES = 128 * 1024 * 1024
_MAX_BH_MEMBER_BYTES = 64 * 1024 * 1024


def _ingest_bloodhound_json(
    ctx: ExecutionContext, payload: Any, source: str
) -> list[Any]:
    items: list[Any] = []
    if not isinstance(payload, dict):
        return items
    meta_type = str((payload.get("meta") or {}).get("type") or "").lower()
    for entry in (payload.get("data") or [])[:2000]:
        if not isinstance(entry, dict):
            continue
        props = entry.get("Properties") or {}
        name = str(props.get("name") or entry.get("ObjectIdentifier") or "").strip()
        if not name:
            continue
        domain = str(props.get("domain") or ctx.normalized_target).lower()
        if meta_type == "users":
            items.append(ctx.item("ad_account", name, source, attributes={"ad_domain": domain}))
        elif meta_type == "groups":
            items.append(ctx.item("ad_group", name, source, attributes={"ad_domain": domain}))
        elif meta_type == "computers":
            items.append(ctx.item("ad_computer", name, source, attributes={"ad_domain": domain}))
        elif meta_type == "domains":
            items.append(ctx.item("ad_domain", name, source))
    return items


def _ingest_bloodhound_zip(
    ctx: ExecutionContext, zip_path: Path, source: str
) -> tuple[list[Any], list[Artifact], list[str]]:
    items: list[Any] = []
    artifacts: list[Artifact] = []
    errors: list[str] = []
    if not zip_path.exists():
        return items, artifacts, errors
    if zip_path.stat().st_size > _MAX_BH_ZIP_TOTAL_BYTES:
        errors.append(f"BloodHound archive exceeds size limit: {zip_path.name}")
        return items, artifacts, errors
    raw_bytes = zip_path.read_bytes()
    artifacts.append(
        Artifact(
            filename=zip_path.name,
            data=raw_bytes,
            description=f"BloodHound-compatible collection archive from {source}",
        )
    )
    try:
        with zipfile.ZipFile(zip_path) as zf:
            total_uncompressed = 0
            json_count = 0
            for info in zf.infolist():
                if not info.filename.lower().endswith(".json"):
                    continue
                json_count += 1
                if json_count > 500:
                    errors.append(f"BloodHound archive member limit reached in {zip_path.name}")
                    break
                if info.file_size > _MAX_BH_MEMBER_BYTES:
                    errors.append(f"skipped oversized JSON member {info.filename} in {zip_path.name}")
                    continue
                total_uncompressed += info.file_size
                if total_uncompressed > _MAX_BH_ZIP_TOTAL_BYTES:
                    errors.append(f"BloodHound archive uncompressed size exceeded limit in {zip_path.name}")
                    break
                payload, errs = parse_json_document(zf.read(info.filename).decode("utf-8", errors="replace"))
                errors.extend(errs)
                items.extend(_ingest_bloodhound_json(ctx, payload, source))
    except zipfile.BadZipFile:
        errors.append(f"corrupt BloodHound archive: {zip_path.name}")
    return items, artifacts, errors


class SharpHoundAdapter(CLIAdapter):
    spec = ToolSpec(
        key="sharphound",
        name="SharpHound",
        module="ad",
        description="Read-only Active Directory relationship collector producing BloodHound-compatible archives.",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="SharpHound.exe",
        binary_aliases=("sharphound",),
        version_args=("--help",),
        health_return_codes=(0, 1, 2),
        install_hint="https://github.com/SpecterOps/SharpHound/releases",
        docs_url="https://bloodhound.specterops.io/",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("ad_domain",),
        os_support=("windows",),
        known_limitations="Windows collector; integrates with BloodHound without duplicating BloodHound storage.",
        operations={
            "ad_collection": OperationSpec(
                name="ad_collection",
                description="Collect read-only AD inventory (DCOnly default) for BloodHound ingestion.",
                method=AD_COLLECTION,
                safety=SafetyClass.SENSITIVE,
                result_types=("ad_domain", "ad_account", "ad_group", "ad_computer"),
                network=False,
                requires_approval=True,
                timeout_seconds=1800,
                target_kinds=("ad_domain",),
            )
        },
    )

    def redact_params(self, params: dict[str, Any]) -> dict[str, Any]:
        return redact_value(params)

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        collection = str(ctx.params.get("collection_method") or "DCOnly")
        if collection not in _SAFE_BH_COLLECTIONS:
            raise InputValidationError(
                f"unsupported SharpHound collection method {collection!r}; allowed: {sorted(_SAFE_BH_COLLECTIONS)}"
            )
        argv = [
            self.binary_path or "SharpHound.exe",
            "-c",
            collection,
            "-d",
            ctx.normalized_target,
            "--outputdirectory",
            str(ctx.workdir),
            "--zipfilename",
            "sharphound.zip",
            "--nozip" if ctx.params.get("no_zip") else "--zip",
        ]
        if ctx.params.get("domain_controller"):
            dc = str(ctx.params["domain_controller"]).strip()
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", dc):
                raise InputValidationError("invalid domain_controller host")
            argv += ["--domaincontroller", dc]
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        zip_files = sorted(ctx.workdir.glob("*.zip"))
        items = [ctx.item("ad_domain", ctx.normalized_target, "sharphound")]
        artifacts: list[Artifact] = []
        errors: list[str] = []
        for zpath in zip_files:
            z_items, z_arts, z_errs = _ingest_bloodhound_zip(ctx, zpath, "sharphound")
            items.extend(z_items)
            artifacts.extend(z_arts)
            errors.extend(z_errs)
        if not zip_files:
            for jpath in sorted(ctx.workdir.glob("*.json"))[:200]:
                if jpath.stat().st_size > _MAX_BH_MEMBER_BYTES:
                    continue
                payload, errs = parse_json_document(jpath.read_text(encoding="utf-8", errors="replace"))
                errors.extend(errs)
                items.extend(_ingest_bloodhound_json(ctx, payload, "sharphound"))
        return AdapterOutput(items=items, artifacts=artifacts, errors=errors)


class BloodHoundPythonAdapter(CLIAdapter):
    spec = ToolSpec(
        key="bloodhound_python",
        name="bloodhound-python",
        module="ad",
        description="Python Active Directory collector for BloodHound (least-privilege, approval-gated).",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="bloodhound-python",
        version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="pipx install bloodhound",
        docs_url="https://github.com/dirkjanm/BloodHound.py",
        license="MIT",
        verification="fixture_tested",
        target_kinds=("ad_domain",),
        operations={
            "ad_collection": OperationSpec(
                name="ad_collection",
                description="Collect AD objects/relationships for BloodHound without credential dumping.",
                method=AD_COLLECTION,
                safety=SafetyClass.SENSITIVE,
                result_types=("ad_domain", "ad_account", "ad_group", "ad_computer"),
                network=False,
                requires_approval=True,
                timeout_seconds=1800,
                target_kinds=("ad_domain",),
            )
        },
    )

    def redact_params(self, params: dict[str, Any]) -> dict[str, Any]:
        return redact_value(params)

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        collection = str(ctx.params.get("collection_method") or "DCOnly")
        if collection not in _SAFE_BH_COLLECTIONS:
            raise InputValidationError(
                f"unsupported bloodhound-python collection {collection!r}"
            )
        argv = [
            self.binary_path or "bloodhound-python",
            "-d",
            ctx.normalized_target,
            "-c",
            collection,
            "--zip",
        ]
        if ctx.params.get("nameserver"):
            ns = str(ctx.params["nameserver"]).strip()
            if not re.fullmatch(r"[A-Za-z0-9.:_-]{1,253}", ns):
                raise InputValidationError("invalid nameserver")
            argv += ["-ns", ns]
        if ctx.params.get("username"):
            user = str(ctx.params["username"]).strip()
            if not re.fullmatch(r"[A-Za-z0-9._@\\-]{1,128}", user):
                raise InputValidationError("invalid AD username format")
            argv += ["-u", user]
        if ctx.params.get("kerberos"):
            argv.append("-k")
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        zip_files = sorted(ctx.workdir.glob("*.zip"))
        items = [ctx.item("ad_domain", ctx.normalized_target, "bloodhound_python")]
        artifacts: list[Artifact] = []
        errors: list[str] = []
        for zpath in zip_files:
            z_items, z_arts, z_errs = _ingest_bloodhound_zip(ctx, zpath, "bloodhound_python")
            items.extend(z_items)
            artifacts.extend(z_arts)
            errors.extend(z_errs)
        return AdapterOutput(items=items, artifacts=artifacts, errors=errors)


class Enum4linuxNgAdapter(CLIAdapter):
    spec = ToolSpec(
        key="enum4linux_ng",
        name="enum4linux-ng",
        module="ad",
        description="Structured SMB/RPC/LDAP enumeration with JSON output (approval required).",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="enum4linux-ng",
        version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="pipx install enum4linux-ng",
        docs_url="https://github.com/cddmp/enum4linux-ng",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("ip", "domain"),
        os_support=("linux", "macos"),
        operations={
            "smb_ldap_enum": OperationSpec(
                name="smb_ldap_enum",
                description="Enumerate SMB shares, domain policy, users and groups with JSON export.",
                method=AD_COLLECTION,
                safety=SafetyClass.SENSITIVE,
                result_types=("ad_domain", "ad_account", "ad_group", "service"),
                requires_approval=True,
                timeout_seconds=900,
                target_kinds=("ip", "domain"),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        return [
            self.binary_path or "enum4linux-ng",
            "-A",
            "-oJ",
            str(ctx.workdir / "enum4linux"),
            ctx.normalized_target,
        ]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        report = ctx.workdir / "enum4linux.json"
        if not report.exists():
            return AdapterOutput(errors=["enum4linux-ng did not produce enum4linux.json"])
        payload, errors = parse_json_document(report.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(payload, dict):
            return AdapterOutput(errors=errors or ["unexpected enum4linux-ng JSON shape"])

        items = []
        domain_name = str((payload.get("os_info") or {}).get("domain") or "")
        if domain_name:
            items.append(ctx.item("ad_domain", domain_name.lower(), "enum4linux_ng"))
        for user in (payload.get("users") or {}).values() if isinstance(payload.get("users"), dict) else []:
            if isinstance(user, dict) and user.get("username"):
                items.append(
                    ctx.item(
                        "ad_account",
                        str(user["username"]),
                        "enum4linux_ng",
                        attributes={"ad_domain": domain_name or None, "rid": user.get("rid")},
                    )
                )
        for group in (payload.get("groups") or {}).values() if isinstance(payload.get("groups"), dict) else []:
            if isinstance(group, dict) and group.get("groupname"):
                items.append(
                    ctx.item(
                        "ad_group",
                        str(group["groupname"]),
                        "enum4linux_ng",
                        attributes={"ad_domain": domain_name or None, "type": group.get("type")},
                    )
                )
        for share_name, share_info in (payload.get("shares") or {}).items() if isinstance(payload.get("shares"), dict) else []:
            items.append(
                ctx.item(
                    "service",
                    f"smb://{ctx.normalized_target}/{share_name}",
                    "enum4linux_ng",
                    attributes={"share": share_name, "access": (share_info or {}).get("access")},
                )
            )
        return AdapterOutput(items=items, errors=errors)


class LdapSearchAdapter(CLIAdapter):
    retain_raw_output = False
    scoped_host_params = ("server",)
    spec = ToolSpec(
        key="ldapsearch",
        name="ldapsearch",
        module="ad",
        description="Read-only LDAP directory query with LDIF parsing (approval required).",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="ldapsearch",
        version_args=("-VV",),
        install_hint="apt install ldap-utils  # Arch: pacman -S openldap",
        docs_url="https://openldap.org/software/man.cgi?query=ldapsearch",
        license="OpenLDAP Public License",
        verification="fixture_tested",
        target_kinds=("ip", "domain", "ad_domain"),
        operations={
            "ldap_query": OperationSpec(
                name="ldap_query",
                description="Run a read-only LDAP search query and parse LDIF attributes.",
                method=AD_COLLECTION,
                safety=SafetyClass.SENSITIVE,
                result_types=("ad_account", "ad_group", "ad_computer", "ad_domain"),
                requires_approval=True,
                timeout_seconds=300,
                target_kinds=("ip", "domain", "ad_domain"),
            )
        },
    )

    def redact_params(self, params: dict[str, Any]) -> dict[str, Any]:
        return redact_value(params)

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        scheme = "ldaps" if ctx.params.get("ldaps", True) else "ldap"
        host = validate_cli_token(
            ctx.params.get("server") or ctx.normalized_target,
            "server",
            pattern=re.compile(r"[A-Za-z0-9.:_-]+"),
            max_length=253,
        )
        base_dn = str(ctx.params.get("base_dn") or "").strip()
        if base_dn and not _SAFE_LDAP_DN.match(base_dn):
            raise InputValidationError("invalid LDAP base_dn")
        ldap_filter = str(ctx.params.get("filter") or "(objectClass=*)").strip()
        if not _SAFE_LDAP_FILTER.match(ldap_filter):
            raise InputValidationError("LDAP filter must be parenthesized and contain safe characters")
        limit = bounded_int(ctx.params.get("size_limit"), "size_limit", default=200, minimum=1, maximum=1000)
        argv = [
            self.binary_path or "ldapsearch",
            "-x",
            "-LLL",
            "-o",
            "ldif-wrap=no",
            "-z",
            str(limit),
            "-H",
            f"{scheme}://{host}",
        ]
        if base_dn:
            argv += ["-b", base_dn]
        argv += ["--", ldap_filter]
        attrs = ctx.params.get("attributes") or ["cn", "sAMAccountName", "dNSHostName", "distinguishedName", "objectClass"]
        if isinstance(attrs, list):
            for attr in attrs[:25]:
                token = validate_cli_token(
                    attr,
                    "attribute",
                    pattern=re.compile(r"[A-Za-z][A-Za-z0-9;._-]{0,63}"),
                    max_length=64,
                )
                if token.lower() in _BLOCKED_LDAP_ATTRS:
                    raise InputValidationError(f"sensitive LDAP attribute query is disallowed: {token}")
                argv.append(token)
        return argv

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        records = parse_ldif_records(output.stdout)
        items = []
        for entry in records[:1000]:
            dn = (entry.get("dn") or [""])[0]
            classes = {c.lower() for c in entry.get("objectClass") or []}
            sam = (entry.get("sAMAccountName") or [""])[0]
            dns_host = (entry.get("dNSHostName") or [""])[0]
            if "computer" in classes or dns_host:
                items.append(ctx.item("ad_computer", dns_host or sam or dn, "ldapsearch", attributes={"dn": dn}))
            elif "group" in classes:
                items.append(ctx.item("ad_group", sam or dn, "ldapsearch", attributes={"dn": dn}))
            elif sam:
                items.append(ctx.item("ad_account", sam, "ldapsearch", attributes={"dn": dn}))
            elif dn:
                items.append(ctx.item("ad_domain", dn, "ldapsearch"))
        return AdapterOutput(items=items, metadata={"entries": len(records)})


class SmbMapAdapter(CLIAdapter):
    spec = ToolSpec(
        key="smbmap",
        name="SMBMap",
        module="ad",
        description="Read-only SMB share and permission enumeration (no file upload/execution).",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="smbmap",
        version_args=("-h",),
        health_return_codes=(0, 1, 2),
        install_hint="pipx install smbmap  # or apt install smbmap",
        docs_url="https://github.com/ShawnDEvans/smbmap",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("ip", "domain"),
        operations={
            "share_enum": OperationSpec(
                name="share_enum",
                description="List SMB shares and read-only permission status on an authorized host.",
                method=AD_COLLECTION,
                safety=SafetyClass.SENSITIVE,
                result_types=("service", "finding"),
                requires_approval=True,
                timeout_seconds=300,
                target_kinds=("ip", "domain"),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        # Strictly read-only: -R/-x/-A/-F/upload/download flags are excluded.
        return [self.binary_path or "smbmap", "-H", ctx.normalized_target, "--no-banner"]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = []
        findings = []
        for raw_line in output.stdout.splitlines():
            line = raw_line.strip()
            if not line or line.startswith(("[+]", "[*]", "---", "Disk")):
                continue
            parts = [part.strip() for part in re.split(r"\s{2,}", line) if part.strip()]
            if len(parts) >= 2 and parts[1].upper() in {"READ ONLY", "READ, WRITE", "WRITE ONLY", "NO ACCESS"}:
                share, perms = parts[0], parts[1]
                comment = redact_text(parts[2]) if len(parts) > 2 else ""
                items.append(
                    ctx.item(
                        "service",
                        f"smb://{ctx.normalized_target}/{share}",
                        "smbmap",
                        attributes={"share": share, "permissions": perms, "comment": comment},
                    )
                )
                if "WRITE" in perms.upper():
                    findings.append(
                        ctx.finding(
                            title=f"Writable SMB share observed: {share}",
                            severity="medium",
                            description=f"SMBMap reported {perms} on //{ctx.normalized_target}/{share}.",
                            endpoint=f"smb://{ctx.normalized_target}/{share}",
                            cwe_ids=["CWE-732"],
                        )
                    )
        return AdapterOutput(items=items, findings=findings)


class SmbClientAdapter(CLIAdapter):
    spec = ToolSpec(
        key="smbclient",
        name="SMBClient",
        module="ad",
        description="Read-only SMB share listing via smbclient -L (no file transfer or execution).",
        execution="cli",
        safety=SafetyClass.SENSITIVE,
        binary="smbclient",
        version_args=("--version",),
        install_hint="apt install smbclient  # Arch: pacman -S smbclient",
        docs_url="https://www.samba.org/samba/docs/current/man-html/smbclient.1.html",
        license="GPL-3.0",
        verification="fixture_tested",
        target_kinds=("ip", "domain"),
        operations={
            "share_list": OperationSpec(
                name="share_list",
                description="List SMB shares advertised by an authorized host.",
                method=AD_COLLECTION,
                safety=SafetyClass.SENSITIVE,
                result_types=("service",),
                requires_approval=True,
                timeout_seconds=180,
                target_kinds=("ip", "domain"),
            )
        },
    )

    def build_argv(self, ctx: ExecutionContext) -> list[str]:
        return [self.binary_path or "smbclient", "-L", f"//{ctx.normalized_target}", "-N"]

    def parse(self, ctx: ExecutionContext, output: Any) -> AdapterOutput:
        items = []
        for raw_line in output.stdout.splitlines():
            match = _SMB_SHARE_LINE.match(raw_line)
            if not match:
                continue
            share, share_type, comment = match.groups()
            if share.lower() == "sharename":
                continue
            items.append(
                ctx.item(
                    "service",
                    f"smb://{ctx.normalized_target}/{share}",
                    "smbclient",
                    attributes={"share": share, "type": share_type, "comment": redact_text(comment.strip())},
                )
            )
        return AdapterOutput(items=items)
