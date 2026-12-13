"""HTML and JSON reports."""
import json
from html import escape


def write_json(data, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def write_html(data, path):
    rows = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            r["port"],
            escape(r["service"]),
            escape(r["banner"]) or "-",
            "<br>".join(escape(x) for x in r["risks"]) or "-",
        )
        for r in data["results"]
    ) or '<tr><td colspan="4">No open ports found</td></tr>'

    # Banners come from the target, so everything is escaped.
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Scan report</title>
<style>
body {{ font-family: sans-serif; margin: 2rem; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #ccc; padding: 8px; text-align: left; vertical-align: top; }}
th {{ background: #1f2937; color: #fff; }}
</style></head><body>
<h1>Scan report</h1>
<p><b>Target:</b> {escape(data["target"])} ({escape(data["ip"])})<br>
<b>Time:</b> {escape(data["time"])}<br>
<b>Ports scanned:</b> {data["ports_scanned"]} in {data["duration_seconds"]} s</p>
<table><tr><th>Port</th><th>Service</th><th>Banner</th><th>Risk flags</th></tr>{rows}</table>
</body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(page)
