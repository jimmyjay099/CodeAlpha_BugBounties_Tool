import html

def generate_html_report(report, outpath="vulnxplore_bb_report.html"):
    meta = report.get("meta", {})
    code_findings = report["results"].get("code_findings", [])
    web_findings = report["results"].get("web_findings", {})

    html_parts = []
    html_parts.append(f"<html><head><meta charset='utf-8'><title>{html.escape(meta.get('tool','Report'))}</title>")
    html_parts.append("<style>body{font-family:Arial,Helvetica,sans-serif;padding:20px}h1{color:#2b2b2b}pre{background:#f3f3f3;padding:10px;overflow:auto}</style></head><body>")
    html_parts.append(f"<h1>{html.escape(meta.get('tool','VulnXplore-BB'))} Report</h1>")
    html_parts.append(f"<p><strong>Generated:</strong> {html.escape(meta.get('generated_at',''))}</p>")
    html_parts.append(f"<p><strong>Mode:</strong> {html.escape(meta.get('mode',''))} &nbsp; <strong>Target:</strong> {html.escape(meta.get('target',''))}</p>")

    # Code Findings
    html_parts.append("<h2>Code Findings</h2>")
    if not code_findings:
        html_parts.append("<p>No code findings.</p>")
    else:
        html_parts.append("<ul>")
        for f in code_findings:
            html_parts.append("<li>")
            html_parts.append(f"<b>{html.escape(f['description'])}</b> — <i>{html.escape(f['file'])}:{f['lineno']}</i>")
            html_parts.append(f"<pre>{html.escape(f.get('snippet',''))}</pre>")
            html_parts.append("</li>")
        html_parts.append("</ul>")

    # Web Findings
    html_parts.append("<h2>Web Findings</h2>")
    if not web_findings:
        html_parts.append("<p>No web findings.</p>")
    else:
        for category, findings in web_findings.items():
            html_parts.append(f"<h3>{html.escape(category.replace('_',' ').title())}</h3>")
            if not findings:
                html_parts.append("<p>No issues found.</p>")
                continue
            html_parts.append("<ul>")
            for w in findings:
                html_parts.append("<li>")
                html_parts.append(f"<b>{html.escape(w.get('description',''))}</b> — <i>Severity: {html.escape(w.get('severity','N/A'))}</i>")
                if 'payload' in w:
                    html_parts.append(f"<br><small>Payload: <code>{html.escape(w['payload'])}</code></small>")
                html_parts.append("</li>")
            html_parts.append("</ul>")

    html_parts.append("</body></html>")

    with open(outpath, "w", encoding="utf-8") as f:
        f.write("\n".join(html_parts))
