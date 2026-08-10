from __future__ import annotations

import html
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any


def render_markdown(
    manifest: Mapping[str, Any],
    findings_document: Mapping[str, Any],
    coverage: Mapping[str, Any],
) -> str:
    """Project the three authoritative contract documents to Markdown.

    The projection deliberately accepts no database, model, or source-code
    object.  Re-rendering the same canonical documents therefore produces the
    same bytes, and untrusted finding prose cannot create raw HTML or headings.
    """

    status = _text(manifest.get("scanStatus"))
    partial = status == "completed_partial"
    terminal_reason = _text(manifest.get("terminalReason")) or "unspecified"
    findings = _mapping_items(findings_document.get("findings"))

    lines = ["# Code Security Report", ""]
    if partial:
        lines.extend(
            [
                "> [!WARNING]",
                "> **Incomplete scan.** This report covers only the reviewed scope and must not "
                "be interpreted as a clean or complete security result.",
                f"> Terminal reason: `{_code(terminal_reason)}`.",
                "",
            ]
        )

    lines.extend(
        [
            "## Scan",
            "",
            f"- Scan ID: `{_code(_text(manifest.get('scanId')))}`",
            f"- Target ID: `{_code(_text(manifest.get('targetId')))}`",
            f"- Status: `{_code(status)}`",
            f"- Snapshot: `{_code(_text(manifest.get('snapshotDigest')))}`",
            f"- Coverage complete: `{'yes' if manifest.get('coverageComplete') is True else 'no'}`",
            "",
            "## Findings",
            "",
        ]
    )

    if not findings:
        if partial:
            lines.append(
                "No reportable findings were sealed for the reviewed scope. This is not a "
                "complete clean result."
            )
        else:
            lines.append("No reportable findings were identified.")
        lines.append("")
    else:
        counts = Counter(_text(item.get("severity")) for item in findings)
        lines.extend(
            [
                "| Severity | Count |",
                "|---|---:|",
                *[
                    f"| {severity.title()} | {counts.get(severity, 0)} |"
                    for severity in ("critical", "high", "medium", "low")
                ],
                "",
            ]
        )
        for index, finding in enumerate(sorted(findings, key=_finding_sort_key), start=1):
            title = _inline(finding.get("title")) or "Untitled finding"
            severity = _text(finding.get("severity")) or "unknown"
            confidence = finding.get("confidence")
            confidence_text = (
                f"{confidence:.2f}" if isinstance(confidence, (int, float)) else "unavailable"
            )
            lines.extend(
                [
                    f"### {index}. {title}",
                    "",
                    f"- Severity: `{_code(severity)}`",
                    f"- Confidence: `{_code(confidence_text)}`",
                    f"- Family: `{_code(_text(finding.get('familyId')))}`",
                    f"- Finding ID: `{_code(_text(finding.get('findingId')))}`",
                    "",
                    _paragraph(finding.get("summary")),
                    "",
                ]
            )
            locations = _mapping_items(finding.get("locations"))
            if locations:
                lines.extend(["Locations:", ""])
                for location in locations:
                    path = _code(_text(location.get("path")))
                    start = location.get("startLine")
                    end = location.get("endLine")
                    suffix = ""
                    if isinstance(start, int):
                        suffix = f":{start}"
                        if isinstance(end, int) and end != start:
                            suffix += f"-{end}"
                    role = _text(location.get("role"))
                    role_text = f" ({_inline(role)})" if role else ""
                    lines.append(f"- `{path}{_code(suffix)}`{role_text}")
                lines.append("")

            attack_path = finding.get("attackPath")
            if isinstance(attack_path, Mapping):
                lines.extend(["Attack path:", ""])
                for key, label in (
                    ("reachability", "Reachability"),
                    ("dataflow", "Data flow"),
                    ("rationale", "Rationale"),
                    ("changeConditions", "Change conditions"),
                ):
                    if attack_path.get(key) not in (None, "", []):
                        lines.append(f"- **{label}:** {_inline(attack_path[key])}")
                lines.append("")

    files = _mapping_items(coverage.get("files"))
    surfaces = _mapping_items(coverage.get("surfaces"))
    file_counts = Counter(_text(item.get("disposition")) for item in files)
    surface_counts = Counter(_text(item.get("disposition")) for item in surfaces)
    lines.extend(
        [
            "## Coverage",
            "",
            f"- Files recorded: `{len(files)}`",
            f"- Files reviewed: `{file_counts.get('reviewed', 0)}`",
            f"- Files not reviewed: `{file_counts.get('not_reviewed', 0)}`",
            f"- Files failed: `{file_counts.get('failed', 0)}`",
            f"- Risk surfaces recorded: `{len(surfaces)}`",
            f"- Risk surfaces needing follow-up: `{surface_counts.get('needs_follow_up', 0)}`",
            "",
        ]
    )

    unreviewed = [
        item for item in files if _text(item.get("disposition")) in {"failed", "not_reviewed"}
    ]
    if unreviewed:
        lines.extend(["### Unreviewed or failed files", ""])
        for item in sorted(unreviewed, key=lambda value: _text(value.get("path"))):
            reason = _inline(item.get("reason")) or "unspecified"
            lines.append(f"- `{_code(_text(item.get('path')))}` — {reason}")
        lines.append("")

    open_questions = coverage.get("openQuestions")
    if isinstance(open_questions, Sequence) and not isinstance(
        open_questions, (str, bytes, bytearray)
    ):
        questions = [_inline(value) for value in open_questions if _inline(value)]
        if questions:
            lines.extend(["### Open questions", ""])
            lines.extend(f"- {question}" for question in questions)
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _mapping_items(value: Any) -> list[Mapping[str, Any]]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        return []
    return [item for item in value if isinstance(item, Mapping)]


def _finding_sort_key(value: Mapping[str, Any]) -> tuple[int, str]:
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    severity = _text(value.get("severity"))
    return severity_rank.get(severity, 4), _text(value.get("findingId"))


def _paragraph(value: Any) -> str:
    return _inline(value) or "No summary supplied."


def _text(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def _inline(value: Any) -> str:
    collapsed = " ".join(_text(value).split())
    escaped = html.escape(collapsed, quote=False)
    for character in ("\\", "`", "*", "_", "[", "]", "<", ">", "|"):
        escaped = escaped.replace(character, f"\\{character}")
    return escaped


def _code(value: str) -> str:
    return " ".join(value.replace("`", "'").split())
