# core/report.py
import json
import logging
from datetime import datetime
from db.database import DatabaseManager

logger = logging.getLogger(__name__)


class ReportGenerator:
    def __init__(self, db: DatabaseManager):
        self.db = db

    def generate_json(self, output_path: str = "report.json"):
        events   = self.db.query_recent_events(limit=10000)
        report   = {
            "generated_at":  datetime.now().isoformat(),
            "tool":          "SentinelTrace v1.0",
            "total_events":  len(events),
            "events_sample": [dict(e) for e in events[:100]],
        }
        with open(output_path, "w") as f:
            json.dump(report, f, indent=2, default=str)
        logger.info("JSON report written to %s", output_path)
        return output_path

    def generate_html(self, output_path: str = "report.html"):
        events = self.db.query_recent_events(limit=1000)
        rows   = ""
        for e in events:
            rows += (f"<tr><td>{e['timestamp']}</td>"
                     f"<td>{e['pid']}</td>"
                     f"<td>{e['event_type']}</td>"
                     f"<td>{e['description']}</td></tr>\n")

        html = f"""<!DOCTYPE html>
<html>
<head>
  <title>SentinelTrace Report</title>
  <style>
    body {{ font-family: monospace; background: #1e1e2e; color: #cdd6f4; padding: 20px; }}
    h1   {{ color: #89b4fa; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
    th   {{ background: #313244; padding: 8px; text-align: left; color: #89b4fa; }}
    td   {{ padding: 6px 8px; border-bottom: 1px solid #313244; }}
    tr:hover {{ background: #313244; }}
  </style>
</head>
<body>
  <h1>SentinelTrace Report</h1>
  <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
  <p>Total events: {len(events)}</p>
  <table>
    <tr><th>Timestamp</th><th>PID</th><th>Event</th><th>Description</th></tr>
    {rows}
  </table>
</body>
</html>"""
        with open(output_path, "w") as f:
            f.write(html)
        logger.info("HTML report written to %s", output_path)
        return output_path
