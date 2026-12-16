#!/usr/bin/env python3
"""MedAudit-GRC: healthcare security assessment on synthetic data. Standard library only."""
import csv
import json
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SLA = {"Critical": "7 days", "High": "30 days", "Medium": "60 days", "Low": "90 days"}
PASSES = {
    "mfa": lambda a: a["mfa"],
    "logging": lambda a: a["logging"],
    "tls": lambda a: a["tls"] in ("1.2", "1.3"),
    "encrypted": lambda a: a["encrypted"],
    "backup": lambda a: a["backup_days"] <= 90,
    "edr": lambda a: a["edr"],
}

def severity(score):
    return "Critical" if score >= 20 else "High" if score >= 12 else "Medium" if score >= 6 else "Low"

def assess_control(control, assets):
    inherent = int(control["likelihood"]) * int(control["impact"])
    if control["check"] == "admin":
        failed, status = [], {"Implemented": "Compliant", "Partial": "Partial"}.get(control["status"], "Gap")
    else:
        failed = [a for a in assets if not PASSES[control["check"]](a)]
        status = "Gap" if failed else "Compliant"
    if status == "Compliant":
        factor = 0.2
    elif status == "Partial":
        factor = 0.6
    else:
        critical = not failed or any(a["criticality"] == "Critical" for a in failed)
        factor = 1.0 if critical else 0.8
    residual = round(inherent * factor)
    affected = ", ".join(a["name"] for a in failed)
    if not affected:
        affected = "Organization-wide" if status != "Compliant" else "None"
    return dict(control, inherent=inherent, residual=residual, severity=severity(residual),
                state=status, affected=affected)

def assess_vendor(v):
    flags = []
    if v["phi"] and not v["baa"]:
        flags.append("No signed BAA")
    if not v["soc2"]:
        flags.append("No SOC 2 Type II report")
    if v["breach_hours"] > 48:
        flags.append("Breach notice over 48 hours (internal policy)")
    tier = "Critical" if "No signed BAA" in flags else "Medium" if flags else "Low"
    return dict(v, tier=tier, flags="; ".join(flags) or "No issues")

def score(results):
    points = {"Compliant": 1, "Partial": 0.5, "Gap": 0}
    return round(100 * sum(points[r["state"]] for r in results) / len(results), 1)

def load():
    data = ROOT / "data"
    org = json.loads((data / "assets.json").read_text(encoding="utf-8"))
    vendors = json.loads((data / "vendors.json").read_text(encoding="utf-8"))
    with open(data / "controls.csv", newline="", encoding="utf-8") as f:
        controls = list(csv.DictReader(f))
    results = [assess_control(c, org["assets"]) for c in controls]
    findings = sorted((r for r in results if r["state"] != "Compliant"), key=lambda r: -r["residual"])
    return org, results, findings, [assess_vendor(v) for v in vendors]

def table(headers, rows):
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = ""
    for row in rows:
        cells = ""
        for value in row:
            text = escape(str(value))
            if value in ("Critical", "High", "Medium", "Low"):
                text = f'<b class="{value}">{text}</b>'
            cells += f"<td>{text}</td>"
        body += f"<tr>{cells}</tr>"
    return f'<div class="scroll"><table><tr>{head}</tr>{body}</table></div>'

CSS = """
:root{color-scheme:light dark;--bg:#f4f7f8;--card:#fff;--ink:#132a33;--line:#d5e0e3;--accent:#0b6e75}
@media(prefers-color-scheme:dark){:root{--bg:#0f1c21;--card:#16282f;--ink:#e6f0f2;--line:#2c434b;--accent:#57c4c9}}
body{margin:0;padding:32px;background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,Helvetica,sans-serif}
h1{margin:0;font-size:28px}h2{font-size:18px;margin:32px 0 10px;color:var(--accent)}
.stats{display:flex;flex-wrap:wrap;gap:40px;margin-top:20px;border-block:1px solid var(--line);padding:16px 0}
.stats strong{display:block;font-size:34px;color:var(--accent)}
.scroll{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:6px}
table{width:100%;border-collapse:collapse}th,td{padding:9px 12px;text-align:left;border-bottom:1px solid var(--line)}
b{padding:2px 8px;border-radius:4px;color:#fff}.Critical{background:#b42335}.High{background:#b4530f}
.Medium{background:#806300}.Low{background:#23744a}
.stack{display:flex;gap:2px;color:#fff}.stack i{font-style:normal;padding:6px 10px;border-radius:4px}
.s-Compliant{background:#23744a}.s-Partial{background:#806300}.s-Gap{background:#b42335}
.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:32px}
.heat{display:grid;grid-template-columns:20px repeat(5,1fr);gap:3px;text-align:center}
.heat div{min-height:48px;display:flex;flex-wrap:wrap;align-content:center;justify-content:center;gap:4px;color:#fff;font-weight:700;border-radius:4px}
.bar{display:grid;grid-template-columns:minmax(0,1.3fr) 1fr 24px;gap:8px;align-items:center;margin-bottom:6px;font-size:12px}
.bar em{background:var(--line);height:12px;border-radius:3px}.bar em i{display:block;height:100%;border-radius:3px}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
"""

def charts(results, findings):
    counts = {k: sum(r["state"] == k for r in results) for k in ("Compliant", "Partial", "Gap")}
    stack = "".join(f'<i class="s-{k}" style="flex:{n}">{k} {n}</i>' for k, n in counts.items() if n)
    bars = "".join(
        f'<div class="bar"><span>{r["id"]} {escape(r["title"])}</span>'
        f'<em><i class="{r["severity"]}" style="width:{r["residual"] * 4}%"></i></em>{r["residual"]}</div>'
        for r in sorted(results, key=lambda r: -r["residual"]))
    grid = ""
    for likelihood in range(5, 0, -1):
        grid += f"<span>{likelihood}</span>"
        for impact in range(1, 6):
            ids = " ".join(f["id"] for f in findings
                           if int(f["likelihood"]) == likelihood and int(f["impact"]) == impact)
            grid += f'<div class="{severity(likelihood * impact)}">{ids}</div>'
    grid += "<span></span>" + "".join(f"<span>{i}</span>" for i in range(1, 6))
    return (f'<h2>Control status</h2><div class="stack">{stack}</div>'
            '<div class="charts"><section><h2>Inherent risk heatmap (open findings)</h2>'
            f'<div class="heat">{grid}</div><p>Rows: likelihood. Columns: impact.</p></section>'
            f'<section><h2>Residual risk by control (out of 25)</h2>{bars}</section></div>')

def write_reports(org, results, findings, vendors, out):
    out.mkdir(exist_ok=True)
    urgent = sum(f["severity"] in ("Critical", "High") for f in findings)
    stats = [(f"{score(results)}%", "controls compliance"), (len(findings), "open findings"),
             (urgent, "critical or high"), (sum(v["tier"] != "Low" for v in vendors), "vendors at risk")]
    cards = "".join(f"<div><strong>{n}</strong>{t}</div>" for n, t in stats)
    page = f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>MedAudit-GRC</title><style>{CSS}</style><body>
<h1>MedAudit-GRC security assessment</h1>
<p>{escape(org["organization"])}, assessed {org["assessment_date"]}. Synthetic data.</p>
<div class="stats">{cards}</div>
{charts(results, findings)}
<h2>Remediation plan</h2>{table(["ID", "Severity", "Finding", "Affected", "Owner", "Due", "Action"],
    [[f["id"], f["severity"], f["title"], f["affected"], f["owner"], SLA[f["severity"]], f["remediation"]] for f in findings])}
<h2>Control crosswalk and risk (out of 25)</h2>{table(["ID", "Control", "HIPAA 45 CFR", "NIST CSF 2.0", "ISO 27001", "Status", "Inherent", "Residual"],
    [[r["id"], r["title"], r["hipaa"], r["nist"], r["iso"], r["state"], r["inherent"], r["residual"]] for r in results])}
<h2>Vendor risk</h2>{table(["Vendor", "Service", "Risk", "Observations"],
    [[v["name"], v["service"], v["tier"], v["flags"]] for v in vendors])}
</body></html>"""
    (out / "executive_dashboard.html").write_text(page, encoding="utf-8")

    lines = [f"# Remediation roadmap: {org['organization']}", "",
             f"Assessment date: {org['assessment_date']}. Compliance score: {score(results)}%. Synthetic data.", "",
             "| ID | Severity | HIPAA | Finding | Affected | Owner | Due | Action |",
             "|---|---|---|---|---|---|---|---|"]
    for f in findings:
        lines.append("| " + " | ".join([f["id"], f["severity"], f["hipaa"], f["title"], f["affected"],
                     f["owner"], SLA[f["severity"]], f["remediation"]]) + " |")
    lines += ["", "## Vendors", ""] + [f"- **{v['name']}** ({v['tier']}): {v['flags']}" for v in vendors]
    (out / "remediation_roadmap.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

def main():
    org, results, findings, vendors = load()
    write_reports(org, results, findings, vendors, ROOT / "reports")
    print("\nMEDAUDIT-GRC | " + org["organization"])
    print("-" * 70)
    for r in results:
        print(f"{r['id']}  {r['state']:<10} {r['severity']:<9} {r['title']}")
    print("-" * 70)
    print(f"Compliance score: {score(results)}%  |  Open findings: {len(findings)}")
    print("Reports written to the reports/ folder\n")

if __name__ == "__main__":
    main()
