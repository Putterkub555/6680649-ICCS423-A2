"""Render an ExtractionResult as text, JSON, or CSV."""

import csv
import io
import json
from datetime import datetime, timezone

from .extractor import ExtractionResult

# (attribute name on ExtractionResult, display label, --types category)
CATEGORY_LABELS = [
    ("ips", "IPv4 Addresses", "ip"),
    ("urls", "URLs", "url"),
    ("domains", "Domains", "domain"),
    ("emails", "Email Addresses", "email"),
    ("md5", "MD5 Hashes", "hash"),
    ("sha1", "SHA1 Hashes", "hash"),
    ("sha256", "SHA256 Hashes", "hash"),
]

HASH_KEYS = {"md5", "sha1", "sha256"}


def defang_value(value: str) -> str:
    """Defang a single IOC for safe display/sharing (e.g. so a URL can't be clicked)."""
    value = value.replace("https://", "hxxps://").replace("http://", "hxxp://")
    return value.replace(".", "[.]")


def _apply_types_and_defang(result: ExtractionResult, types, defang_output: bool):
    rows = []
    for key, label, category in CATEGORY_LABELS:
        if category not in types:
            continue
        values = getattr(result, key)
        if defang_output and key not in HASH_KEYS:
            values = [defang_value(v) for v in values]
        rows.append((label, key, values))
    return rows


def render(result: ExtractionResult, fmt: str, source_file: str, types,
           defang_output: bool = False) -> str:
    if fmt == "json":
        return _render_json(result, source_file, types, defang_output)
    if fmt == "csv":
        return _render_csv(result, types, defang_output)
    return _render_text(result, source_file, types, defang_output)


def _render_text(result, source_file, types, defang_output) -> str:
    rows = _apply_types_and_defang(result, types, defang_output)
    total = sum(len(values) for _, _, values in rows)

    lines = [
        "IOC Extraction Report",
        "======================",
        f"File: {source_file}",
        f"Total IOCs found: {total}",
        "",
    ]
    if total == 0:
        lines.append("No IOCs found.")
        return "\n".join(lines)

    for label, _key, values in rows:
        if not values:
            continue
        lines.append(f"[{label}] ({len(values)})")
        for value in values:
            lines.append(f"  - {value}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _render_json(result, source_file, types, defang_output) -> str:
    rows = _apply_types_and_defang(result, types, defang_output)
    payload = {
        "source_file": source_file,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_iocs": sum(len(values) for _, _, values in rows),
        "iocs": {key: values for _label, key, values in rows},
    }
    return json.dumps(payload, indent=2) + "\n"


def _render_csv(result, types, defang_output) -> str:
    rows = _apply_types_and_defang(result, types, defang_output)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["type", "value"])
    for _label, key, values in rows:
        for value in values:
            writer.writerow([key, value])
    return buffer.getvalue()
