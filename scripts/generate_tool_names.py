"""Generate docs/tool-names.md from the live registry and MCP server.

Run from the repository root:

    python scripts/generate_tool_names.py
"""

from __future__ import annotations

import asyncio
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from wirefox.core.config import get_settings
from wirefox.core.workflows import WORKFLOWS
from wirefox.integrations.base import ToolSpec
from wirefox.integrations.catalogue import build_registry
from wirefox.server.app import create_server

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs" / "tool-names.md"


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _cell(text: str) -> str:
    return _one_line(text).replace("|", "\\|")


def _operations(spec: ToolSpec) -> str:
    return ", ".join(f"`{name}`" for name in spec.operations)


def _operation_line(name: str, operation: Any) -> str:
    suffix = ", requires approval" if operation.requires_approval else ""
    targets = ", ".join(operation.target_kinds)
    return f"- `{name}` \u2014 {operation.safety.value}{suffix}; targets: {targets}"


def generate() -> str:
    settings = get_settings()
    registry = build_registry(settings)
    specs = registry.specs()
    server = create_server()

    async def _collect_surface():
        return (
            await server.list_tools(),
            await server.list_resources(),
            await server.list_resource_templates(),
            await server.list_prompts(),
        )

    tools, resources, resource_templates, prompts = asyncio.run(_collect_surface())

    modes = Counter(spec.execution for spec in specs)
    verifications = Counter(spec.verification for spec in specs)
    safeties = Counter(spec.safety.value for spec in specs)
    manual = modes["manual"]
    executable = len(specs) - manual
    operations = sum(len(spec.operations) for spec in specs)
    manual_operations = sum(
        len(spec.operations) for spec in specs if spec.execution == "manual"
    )
    executable_operations = operations - manual_operations

    lines: list[str] = [
        "# All tool names",
        "",
        "Complete inventory generated directly from the WireFox registry and MCP server.",
        "Use this file when you need the exact key or operation name; do not guess them.",
        "",
        "Regenerate with:",
        "",
        "```bash",
        "python scripts/generate_tool_names.py",
        "```",
        "",
        "## Counts",
        "",
        "| Category | Count |",
        "| --- | ---: |",
        f"| MCP tools exposed to the client | **{len(tools)}** |",
        f"| Integration entries | **{len(specs)}** |",
        f"| \u2014 Executable integrations | {executable} |",
        f"| \u2014 Manual handoff integrations | {manual} |",
        f"| Operations across all integrations | **{operations}** |",
        f"| \u2014 Executable operations | {executable_operations} |",
        f"| \u2014 Manual operations | {manual_operations} |",
        f"| CLI integrations | {modes['cli']} |",
        f"| API integrations | {modes['api']} |",
        f"| Library integrations | {modes['library']} |",
        f"| MCP integrations | {modes['mcp']} |",
        f"| Manual integrations | {manual} |",
        f"| Verification: `tested` | {verifications['tested']} |",
        f"| Verification: `fixture_tested` | {verifications['fixture_tested']} |",
        f"| Verification: `template` | {verifications['template']} |",
        f"| Verification: `manual` | {verifications['manual']} |",
        f"| Safety: `passive` | {safeties['passive']} |",
        f"| Safety: `active` | {safeties['active']} |",
        f"| Safety: `sensitive` | {safeties['sensitive']} |",
        f"| Safety: `intrusive` | {safeties['intrusive']} |",
        f"| MCP resources | {len(resources)} |",
        f"| MCP resource templates | {len(resource_templates)} |",
        f"| MCP prompts | {len(prompts)} |",
        f"| Built-in workflows | {len(WORKFLOWS)} |",
        "",
        "## MCP tools",
        "",
        f"These are the **{len(tools)}** tools the MCP client can call. "
        "Approval decisions are not tools.",
        "",
        "| # | Tool | Purpose |",
        "| ---: | --- | --- |",
    ]
    for index, tool in enumerate(tools, start=1):
        description = _cell(tool.description or "")
        lines.append(f"| {index} | `{tool.name}` | {description} |")

    lines.extend(
        [
            "",
            "## MCP resources and templates",
            "",
            "| # | URI or template | Name | Description |",
            "| --- | --- | --- | --- |",
        ]
    )
    for index, resource in enumerate(resources, start=1):
        desc = " ".join((resource.description or "").split()).replace("|", "\\|")
        lines.append(
            f"| {index} | `{resource.uri}` (static) | `{resource.name}` | {desc} |"
        )
    for offset, template in enumerate(resource_templates, start=len(resources) + 1):
        desc = " ".join((template.description or "").split()).replace("|", "\\|")
        lines.append(
            f"| {offset} | `{template.uri_template}` (template) | "
            f"`{template.name}` | {desc} |"
        )

    lines.extend(
        [
            "",
            "## MCP prompts",
            "",
            "| # | Prompt name | Arguments | Description |",
            "| --- | --- | --- | --- |",
        ]
    )
    for index, prompt in enumerate(prompts, start=1):
        args = ", ".join(f"`{arg.name}`" for arg in (prompt.arguments or [])) or "none"
        desc = " ".join((prompt.description or "").split()).replace("|", "\\|")
        lines.append(f"| {index} | `{prompt.name}` | {args} | {desc} |")

    lines.extend(
        [
            "",
            "## Built-in workflows",
            "",
            "| # | Workflow | Steps | Description |",
            "| --- | --- | --- | --- |",
        ]
    )
    for index, workflow in enumerate(WORKFLOWS.values(), start=1):
        steps = ", ".join(f"`{step.tool}.{step.operation}`" for step in workflow.steps)
        desc = " ".join(workflow.description.split()).replace("|", "\\|")
        lines.append(f"| {index} | `{workflow.name}` | {steps} | {desc} |")

    lines.extend(
        [
            "",
            "## Integration catalogue",
            "",
            f"All **{len(specs)}** integration keys, grouped by module. "
            "`manual` means the tool is listed for inventory but is never executed.",
            "",
        ]
    )

    by_module: dict[str, list[ToolSpec]] = defaultdict(list)
    for spec in specs:
        by_module[spec.module].append(spec)
    for module in sorted(by_module):
        lines.extend(
            [
                f"### `{module}`",
                "",
                "| Key | Name | Mode | Verification | Operations |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for spec in by_module[module]:
            lines.append(
                f"| `{spec.key}` | {_cell(spec.name)} | {spec.execution} | "
                f"{spec.verification} | {_operations(spec)} |"
            )
        lines.append("")

    lines.extend(
        [
            "## Alphabetical integration names",
            "",
            "| # | Name | Key | Mode |",
            "| ---: | --- | --- | --- |",
        ]
    )
    for index, spec in enumerate(
        sorted(specs, key=lambda item: (item.name.lower(), item.key)), start=1
    ):
        lines.append(f"| {index} | {_cell(spec.name)} | `{spec.key}` | {spec.execution} |")

    lines.extend(
        [
            "",
            "## Operation names",
            "",
            "Every operation is scoped to its integration. "
            "Use the integration key plus the operation name in `run_integration`.",
            "",
        ]
    )
    for spec in specs:
        lines.extend([f"### `{spec.key}` \u2014 {_cell(spec.name)}", ""])
        for name, operation in spec.operations.items():
            lines.append(_operation_line(name, operation))
        lines.append("")

    lines.extend(
        [
            "## Notes",
            "",
            (
                "- Verification tiers: `tested` (live verified), `fixture_tested` "
                "(mocked fixtures), `template` (documented interface), "
                "and `manual` (handoff only)."
            ),
            "- MCP tool names are the callable names; integration keys are passed to "
            "`run_integration` as `tool`.",
            "- Manual integrations return `MANUAL_HANDOFF` and are never executed by WireFox.",
            "- `verification=template` means the adapter was written against documented "
            "interfaces but was not certified against a live service in this build environment.",
            "- Counts are generated from the current registry and can change when adapters "
            "are added or removed.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    OUTPUT.write_text(generate(), encoding="utf-8", newline="\n")
    print(f"wrote {OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
