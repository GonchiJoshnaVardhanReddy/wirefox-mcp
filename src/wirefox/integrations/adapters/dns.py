"""Native DNS resolution adapter (no external binary required)."""

from __future__ import annotations

import ipaddress
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver
import dns.reversename

from wirefox.core.context import ExecutionContext
from wirefox.core.permissions import DNS_RESOLUTION
from wirefox.integrations.base import AdapterOutput, BaseAdapter, OperationSpec, ToolSpec
from wirefox.schemas.common import SafetyClass

ALLOWED_RECORD_TYPES = {"A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA", "SRV", "PTR"}


class DnsAdapter(BaseAdapter):
    spec = ToolSpec(
        key="dns",
        name="DNS Resolver",
        module="dns",
        description="Typed DNS lookups using dnspython (A, AAAA, MX, NS, TXT, CNAME, SOA, CAA, SRV, PTR).",
        execution="library",
        safety=SafetyClass.ACTIVE,
        docs_url="https://dnspython.readthedocs.io/",
        license="ISC",
        verification="tested",
        target_kinds=("domain", "ip"),
        operations={
            "dns_lookup": OperationSpec(
                name="dns_lookup",
                description="Resolve selected DNS record types for a hostname.",
                method=DNS_RESOLUTION,
                safety=SafetyClass.ACTIVE,
                result_types=("dns_record",),
                timeout_seconds=60,
                target_kinds=("domain",),
            ),
            "reverse_lookup": OperationSpec(
                name="reverse_lookup",
                description="Resolve PTR records for an IP address.",
                method=DNS_RESOLUTION,
                safety=SafetyClass.ACTIVE,
                result_types=("dns_record",),
                timeout_seconds=60,
                target_kinds=("ip",),
            ),
        },
    )

    async def execute(self, ctx: ExecutionContext) -> AdapterOutput:
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = min(10.0, float(ctx.params.get("timeout") or 5))
        resolver.lifetime = min(30.0, float(ctx.params.get("timeout") or 10))
        if ctx.operation == "reverse_lookup":
            return await self._reverse(ctx, resolver)
        return await self._forward(ctx, resolver)

    async def _forward(self, ctx: ExecutionContext, resolver: dns.asyncresolver.Resolver) -> AdapterOutput:
        requested = ctx.params.get("record_types") or ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]
        if isinstance(requested, str):
            requested = [item.strip() for item in requested.split(",") if item.strip()]
        record_types = [str(item).upper() for item in requested]
        invalid = [item for item in record_types if item not in ALLOWED_RECORD_TYPES or item == "PTR"]
        if invalid:
            return AdapterOutput(errors=[f"unsupported record types: {', '.join(invalid)}"])
        items = []
        errors: list[str] = []
        metadata: dict[str, Any] = {"record_types": record_types, "nxdomain": False}
        for record_type in record_types:
            try:
                answers = await resolver.resolve(ctx.normalized_target, record_type, raise_on_no_answer=False)
            except dns.resolver.NXDOMAIN:
                metadata["nxdomain"] = True
                break
            except dns.resolver.NoAnswer:
                continue
            except dns.exception.Timeout:
                errors.append(f"DNS timeout for {record_type}")
                continue
            except dns.resolver.NoNameservers:
                errors.append(f"no nameservers available for {record_type}")
                continue
            except Exception as exc:
                errors.append(f"DNS {record_type} lookup failed: {exc}")
                continue
            if answers.rrset is None:
                continue
            for answer in answers:
                items.extend(self._record_items(ctx, record_type, answer))
                if len(items) >= 5000:
                    errors.append("DNS result limit reached")
                    return AdapterOutput(items=items, errors=errors, metadata=metadata)
        return AdapterOutput(items=items, errors=errors, metadata=metadata)

    async def _reverse(self, ctx: ExecutionContext, resolver: dns.asyncresolver.Resolver) -> AdapterOutput:
        try:
            address = ipaddress.ip_address(ctx.normalized_target)
        except ValueError:
            return AdapterOutput(errors=["reverse_lookup requires an IP address"])
        try:
            query = dns.reversename.from_address(str(address))
            answers = await resolver.resolve(query, "PTR", raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            return AdapterOutput(metadata={"nxdomain": True})
        except dns.exception.Timeout:
            return AdapterOutput(errors=["PTR lookup timed out"])
        except Exception as exc:
            return AdapterOutput(errors=[f"PTR lookup failed: {exc}"])
        items = []
        if answers.rrset is not None:
            for answer in answers:
                items.append(
                    ctx.item(
                        "dns_record",
                        str(answer.target).rstrip("."),
                        "dns",
                        attributes={"record_type": "PTR", "name": str(address), "ttl": answers.rrset.ttl},
                    )
                )
        return AdapterOutput(items=items)

    @staticmethod
    def _record_items(ctx: ExecutionContext, record_type: str, answer: Any) -> list[Any]:
        name = ctx.normalized_target
        ttl = getattr(getattr(answer, "rrset", None), "ttl", None)
        attributes: dict[str, Any] = {"record_type": record_type, "name": name, "ttl": ttl}
        if record_type in {"A", "AAAA"}:
            value = str(answer.address)
        elif record_type == "MX":
            value = f"{answer.preference} {str(answer.exchange).rstrip('.')}"
            attributes.update(
                {"exchange": str(answer.exchange).rstrip("."), "preference": answer.preference}
            )
        elif record_type == "NS":
            value = str(answer.target).rstrip(".")
            attributes["nameserver"] = value
        elif record_type == "CNAME" or record_type == "PTR":
            value = str(answer.target).rstrip(".")
        elif record_type == "TXT":
            value = "".join(part.decode("utf-8", errors="replace") for part in answer.strings)
        elif record_type == "SOA":
            value = str(answer.mname).rstrip(".")
            attributes.update(
                {
                    "rname": str(answer.rname).rstrip("."),
                    "serial": answer.serial,
                    "refresh": answer.refresh,
                    "retry": answer.retry,
                    "expire": answer.expire,
                    "minimum": answer.minimum,
                }
            )
        elif record_type == "CAA":
            tag_text = answer.tag.decode("utf-8", errors="replace") if isinstance(answer.tag, bytes) else str(answer.tag)
            caa_text = answer.value.decode("utf-8", errors="replace") if isinstance(answer.value, bytes) else str(answer.value)
            value = f"{answer.flags} {tag_text} {caa_text}"
            attributes.update({"flags": answer.flags, "tag": tag_text, "caa_value": caa_text})
        elif record_type == "SRV":
            value = f"{answer.priority} {answer.weight} {answer.port} {str(answer.target).rstrip('.')}"
            attributes.update(
                {
                    "priority": answer.priority,
                    "weight": answer.weight,
                    "port": answer.port,
                    "target": str(answer.target).rstrip("."),
                }
            )
        else:
            value = answer.to_text()
        return [ctx.item("dns_record", value, "dns", attributes=attributes)]
