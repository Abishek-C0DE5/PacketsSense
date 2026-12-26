"""export_service.py — Export detection events to JSON, CSV, Markdown (or optional PDF)."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_csv_cell(value) -> str:
    """Serialise a cell value and neutralise spreadsheet formula injection."""
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        text = json.dumps(value, separators=(",", ":"))
    else:
        text = str(value)
    if text and text[0] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


class ExportService:
    def __init__(self, event_repo) -> None:
        self._repo = event_repo

    def export_json(self, filters: dict) -> tuple[bytes, str]:
        events = self._fetch_events(filters)
        return json.dumps(events, indent=2).encode("utf-8"), self._filename("json")

    def export_csv(self, filters: dict) -> tuple[str, str]:
        events = self._fetch_events(filters)
        if not events:
            return "", self._filename("csv")
        fieldnames = list(events[0].keys())
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for row in events:
            writer.writerow({k: _safe_csv_cell(row.get(k)) for k in fieldnames})
        return buf.getvalue(), self._filename("csv")

    def export_markdown(self, filters: dict) -> tuple[str, str]:
        events = self._fetch_events(filters)
        lines = [
            "# PacketSense Detection Export",
            f"\nGenerated: {datetime.now(timezone.utc).isoformat()}",
            f"\nTotal events: {len(events)}",
            "\n## Summary\n",
            "| # | Timestamp | Attack Type | Severity | Source IP | Blocked |",
            "|---|-----------|-------------|----------|-----------|---------|",
        ]
        for i, e in enumerate(events, 1):
            lines.append(
                f"| {i} | {e.get('timestamp', '')} | {e.get('attack_type', '')} "
                f"| {e.get('severity', '')} | {e.get('source_ip', '')} "
                f"| {'Yes' if e.get('blocked') else 'No'} |"
            )
        lines.append("\n## Event Details\n")
        for e in events:
            lines.append(
                f"### {e.get('attack_type', 'Unknown')} — {e.get('timestamp', '')}\n"
                f"- **Severity:** {e.get('severity', '')}\n"
                f"- **Source IP:** {e.get('source_ip', '')}\n"
                f"- **Rule:** {e.get('rule_name', '')}\n"
                f"- **MITRE ATT&CK:** {e.get('mitre_tactic', '')} {e.get('mitre_technique', '')}\n"
                f"- **Explanation:** {e.get('explanation', '')}\n"
                f"- **Recommendation:** {e.get('recommendation', '')}\n"
            )
        return "\n".join(lines), self._filename("md")

    def export_pdf(self, filters: dict) -> tuple[bytes, str]:
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.pdfgen import canvas as rl_canvas
        except ImportError:
            try:
                import weasyprint
            except ImportError:
                raise ImportError("Neither reportlab nor weasyprint is installed.")
            md_content, _ = self.export_markdown(filters)
            html = f"<html><body><pre>{md_content}</pre></body></html>"
            return weasyprint.HTML(string=html).write_pdf(), self._filename("pdf")

        events = self._fetch_events(filters)
        buf = io.BytesIO()
        c = rl_canvas.Canvas(buf, pagesize=letter)
        c.setFont("Helvetica", 10)
        y = 750
        c.drawString(50, y, f"PacketSense Export — {datetime.now(timezone.utc).date()}")
        y -= 20
        for e in events:
            line = f"{e.get('timestamp', '')}  {e.get('attack_type', '')}  {e.get('severity', '')}  {e.get('source_ip', '')}"
            c.drawString(50, y, line[:100])
            y -= 14
            if y < 50:
                c.showPage()
                y = 750
        c.save()
        return buf.getvalue(), self._filename("pdf")

    def _fetch_events(self, filters: dict) -> list[dict]:
        return self._repo.get_all(filters=filters, limit=10000, offset=0)

    def _filename(self, fmt: str) -> str:
        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return f"packetsense-export-{date_str}.{fmt}"
