from __future__ import annotations
import html
from typing import Any, Dict, List

def _e(v: Any) -> str:
    return html.escape("" if v is None else str(v))

def _badge(sev: str) -> str:
    sev = (sev or "info").lower()
    colors = {"critical": ("#7f1d1d", "#fee2e2"), "high": ("#991b1b", "#fee2e2"), "medium": ("#92400e", "#fef3c7"), "low": ("#1d4ed8", "#dbeafe"), "info": ("#374151", "#e5e7eb")}
    fg, bg = colors.get(sev, ("#374151", "#e5e7eb"))
    return f'<span style="padding:2px 8px;border-radius:999px;background:{bg};color:{fg};font-size:12px;font-weight:600;">{_e(sev.upper())}</span>'

def _findings_table(findings: List[Dict[str, Any]], title: str) -> str:
    rows = []
    for f in findings:
        ev = f.get("evidence", {})
        rows.append(f'''
        <tr>
          <td>{_e(f.get("id"))}</td>
          <td>{_e(f.get("artifact_type"))}</td>
          <td>{_e(f.get("rule_id"))}</td>
          <td>{_e(f.get("title"))}</td>
          <td>{_badge(f.get("severity", "info"))}</td>
          <td>{_e(f.get("file_path"))}</td>
          <td>{_e(f.get("line"))}</td>
          <td><code>{_e(ev.get("matched_text", ""))[:180]}</code></td>
        </tr>
        ''')
    if not rows:
        rows.append('<tr><td colspan="8" style="text-align:center;color:#6b7280;">No findings</td></tr>')
    return f'''
    <section class="card">
      <h2>{_e(title)}</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>Artifact</th><th>Rule</th><th>Title</th><th>Severity</th><th>File</th><th>Line</th><th>Matched</th></tr></thead>
          <tbody>{"".join(rows)}</tbody>
        </table>
      </div>
    </section>
    '''

def _patches(patch_results: List[Dict[str, Any]]) -> str:
    if not patch_results:
        return '<section class="card"><h2>Patch Details</h2><p>No patch results recorded.</p></section>'
    blocks = []
    for r in patch_results:
        prov = r.get("provenance", {})
        proof = r.get("patch_proof", {})
        blocks.append(f'''
        <div class="patch-block">
          <h3>{_e(r.get("finding_id"))} — {_e(r.get("status"))}</h3>
          <p><strong>Agent:</strong> {_e(r.get("agent"))}</p>
          <p><strong>File:</strong> {_e(r.get("file_path"))}</p>
          <p><strong>Rule ID:</strong> {_e(r.get("rule_id"))}</p>
          <p><strong>Reason:</strong> {_e(r.get("reason"))}</p>
          <div class="subgrid">
            <div>
              <h4>AI Provenance</h4>
              <p><strong>Provider:</strong> {_e(prov.get("provider"))}</p>
              <p><strong>Model:</strong> {_e(prov.get("model"))}</p>
              <p><strong>Prompt Hash:</strong> <code>{_e(prov.get("prompt_hash"))}</code></p>
            </div>
            <div>
              <h4>Patch Proof</h4>
              <p><strong>Before</strong></p><pre>{_e(proof.get("before_snippet", ""))}</pre>
              <p><strong>After</strong></p><pre>{_e(proof.get("after_snippet", ""))}</pre>
            </div>
          </div>
        </div>
        ''')
    return f'<section class="card"><h2>Patch Details</h2>{"".join(blocks)}</section>'

def build_html_report(summary: Dict[str, Any]) -> str:
    before_scan = summary.get("before_scan", {})
    before_findings = before_scan.get("findings", [])
    validation = summary.get("validation", {})
    after_scan = validation.get("after_scan", {})
    after_findings = after_scan.get("findings", [])
    patch_db_entries = summary.get("patch_db_entries", 0)
    verdict = summary.get("verdict", "REJECT")
    verdict_fg = "#166534" if verdict == "ACCEPT" else "#991b1b"
    verdict_bg = "#dcfce7" if verdict == "ACCEPT" else "#fee2e2"
    exploit = summary.get("exploit_verification", {})
    tests = validation.get("tests", {})
    return f'''<!DOCTYPE html>
<html><head><meta charset="utf-8"/><title>PatchPilot Report</title>
<style>
body{{font-family:Arial,sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:24px}}
.container{{max-width:1200px;margin:0 auto}}
.hero,.card{{background:white;border-radius:18px;padding:24px;box-shadow:0 8px 24px rgba(0,0,0,.06);margin-bottom:20px}}
.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}}
.stat{{background:#f8fafc;border:1px solid #e5e7eb;border-radius:14px;padding:14px}}
.label{{display:block;color:#64748b;font-size:12px;margin-bottom:6px}}
.value{{font-size:24px;font-weight:700}}
.verdict{{display:inline-block;padding:10px 16px;border-radius:999px;font-weight:700;color:{verdict_fg};background:{verdict_bg}}}
table{{width:100%;border-collapse:collapse;font-size:14px}}th,td{{border-bottom:1px solid #e5e7eb;text-align:left;padding:10px;vertical-align:top}}th{{background:#f8fafc}}
.table-wrap{{overflow-x:auto}}pre,code{{background:#0f172a;color:#e2e8f0;border-radius:10px;padding:10px;overflow-x:auto;white-space:pre-wrap;word-break:break-word}}
.patch-block{{border:1px solid #e5e7eb;border-radius:16px;padding:16px;margin-bottom:16px;background:#fcfcfd}}.subgrid{{display:grid;grid-template-columns:1fr 1fr;gap:16px}}
</style></head>
<body><div class="container">
<section class="hero">
  <h1>PatchPilot v3.1 Security Hardening Report</h1>
  <p><strong>Run ID:</strong> {_e(summary.get("run_id"))}</p>
  <p><strong>Artifact Type:</strong> {_e(summary.get("artifact_type"))}</p>
  <p><span class="verdict">Verdict: {_e(verdict)}</span></p>
  <div class="stats">
    <div class="stat"><span class="label">Findings Before</span><span class="value">{_e(validation.get("before_count", before_scan.get("finding_count", len(before_findings))))}</span></div>
    <div class="stat"><span class="label">Findings After</span><span class="value">{_e(validation.get("after_count", after_scan.get("finding_count", len(after_findings))))}</span></div>
    <div class="stat"><span class="label">Patch DB Entries</span><span class="value">{_e(patch_db_entries)}</span></div>
    <div class="stat"><span class="label">Removed IDs</span><span class="value">{_e(len(validation.get("removed_finding_ids", [])))}</span></div>
  </div>
</section>
<section class="card">
  <h2>Validation Summary</h2>
  <p><strong>Accepted:</strong> {_e(validation.get("accepted"))}</p>
  <p><strong>Patch Success:</strong> {_e(validation.get("summary", {}).get("patch_success"))}</p>
  <p><strong>Findings Not Worse:</strong> {_e(validation.get("summary", {}).get("findings_not_worse"))}</p>
  <p><strong>Tests OK:</strong> {_e(validation.get("summary", {}).get("tests_ok"))}</p>
</section>
{_findings_table(before_findings, "Findings Before")}
{_findings_table(after_findings, "Findings After")}
{_patches(summary.get("patch_results", []))}
<section class="card">
  <h2>Exploit Verification Results</h2>
  <p><strong>Safe:</strong> {_e(exploit.get("safe"))}</p>
  <p><strong>Summary:</strong> {_e(exploit.get("summary"))}</p>
  <p><strong>Remaining Risk Count:</strong> {_e(exploit.get("remaining_risk_count", 0))}</p>
  <p><strong>Residual Token Hits:</strong> {_e(exploit.get("lightweight_file_checks", {}).get("hit_count", 0))}</p>
</section>
<section class="card">
  <h2>Test Execution</h2>
  <p><strong>Ran:</strong> {_e(tests.get("ran"))}</p>
  <p><strong>Runner:</strong> {_e(tests.get("runner"))}</p>
  <p><strong>Passed:</strong> {_e(tests.get("passed"))}</p>
  <pre>{_e(tests.get("output", ""))}</pre>
</section>
</div></body></html>'''
