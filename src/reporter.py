import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, List, Tuple


def write_reports(findings: Iterable[Any], base_path: Path) -> Tuple[Path, Path]:
    rows: List[dict] = [asdict(item) for item in findings]
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(rows),
        "findings": rows,
    }

    root = base_path.with_suffix("")
    root.parent.mkdir(parents=True, exist_ok=True)
    json_path = root.with_suffix(".json")
    md_path = root.with_suffix(".md")

    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    lines = [
        "# Lab Assessment Summary",
        f"- Generated: {payload['generated_at']}",
        f"- Total findings: {payload['total_findings']}",
        "",
        "| Target | Port | Service | Status | Remediation |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in rows:
        lines.append(
            f"| {r.get('target', '')} | {r.get('port', '')} | {r.get('service', '')} | "
            f"{r.get('status', '')} | {r.get('remediation', '')} |"
        )
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path