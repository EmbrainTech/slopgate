"""Camo-safe adaptive light/dark SVG report card generator.

Strictly GitHub Camo-compliant:
  - Zero <script> tags
  - Zero <foreignObject> tags
  - Zero external image or font URLs
  - Automatic light/dark theme via CSS `@media (prefers-color-scheme: dark)`
"""
from __future__ import annotations

from xml.sax.saxutils import escape

from slopgate import __version__
from slopgate.models import BenchmarkReport, ProofSummary, SabotageReport

_ADAPTIVE_CSS = """
    :root {
      --bg: #ffffff;
      --surface: #f6f8fa;
      --border: #d0d7de;
      --text: #1f2328;
      --muted: #57606a;
      --subtle: #6e7781;
      --track: #eaeef2;
      --pass-bg: #dafbe1;
      --pass-fg: #116329;
      --pass-bar: #1a7f37;
      --warn-bg: #fff8c5;
      --warn-fg: #7d4e00;
      --warn-bar: #bf8700;
      --fail-bg: #ffebe9;
      --fail-fg: #a40e26;
      --fail-bar: #cf222e;
      --na-bg: #eaeef2;
      --na-fg: #57606a;
      --accent: #0969da;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0d1117;
        --surface: #161b22;
        --border: #30363d;
        --text: #e6edf3;
        --muted: #8b949e;
        --subtle: #6e7681;
        --track: #21262d;
        --pass-bg: #12261e;
        --pass-fg: #3fb950;
        --pass-bar: #2ea043;
        --warn-bg: #272115;
        --warn-fg: #d29922;
        --warn-bar: #d29922;
        --fail-bg: #2d1418;
        --fail-fg: #f85149;
        --fail-bar: #da3633;
        --na-bg: #21262d;
        --na-fg: #8b949e;
        --accent: #58a6ff;
      }
    }
    .card-bg { fill: var(--bg); stroke: var(--border); stroke-width: 1; }
    .panel { fill: var(--surface); stroke: var(--border); stroke-width: 1; }
    .title { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif; font-weight: 700; fill: var(--text); }
    .label { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif; font-weight: 500; fill: var(--muted); }
    .subtle { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif; fill: var(--subtle); }
    .mono { font-family: ui-monospace, 'SF Mono', 'JetBrains Mono', 'Cascadia Code', Menlo, Consolas, monospace; fill: var(--text); }
    .mono-muted { font-family: ui-monospace, 'SF Mono', 'JetBrains Mono', 'Cascadia Code', Menlo, Consolas, monospace; fill: var(--muted); }
    .track { fill: var(--track); }
    .divider { stroke: var(--border); stroke-width: 1; }
"""


def _status_colors(status: str) -> tuple[str, str]:
    st = status.upper()
    if st == "PASS":
        return "var(--pass-bg)", "var(--pass-fg)"
    if st == "WARN":
        return "var(--warn-bg)", "var(--warn-fg)"
    if st == "FAIL":
        return "var(--fail-bg)", "var(--fail-fg)"
    return "var(--na-bg)", "var(--na-fg)"


def _trunc(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


def render_scan_svg(summary: ProofSummary) -> str:
    """Render an adaptive light/dark Camo-safe SVG card for a SlopGate scan report."""
    w, h = 760, 392
    verdict_bg, verdict_fg = _status_colors(summary.verdict)
    grade_bg, grade_fg = _status_colors("PASS" if summary.verdict == "PASS" else "FAIL")
    target_txt = escape(_trunc(summary.target, 48))
    sha_short = escape(summary.source_tree_sha256[:12] if summary.source_tree_sha256 else "none")
    proof_short = escape(summary.proof_sha256[:12] if summary.proof_sha256 else "none")
    lang_detail = f"{summary.py_files} Py / {summary.js_ts_files} JS-TS"

    kpis = [
        ("FILES SCANNED", str(summary.files_scanned), lang_detail),
        ("BLOCKERS", str(summary.blocker_count), "unsuppressible M1/M2"),
        ("WARNINGS", str(summary.warn_count), f"overrides: {summary.override_count}"),
        ("RUNTIME", f"{summary.elapsed_ms:.1f} ms", f"tree: {sha_short}"),
    ]

    kpi_svg: list[str] = []
    kx = 24
    kw = 172
    kgap = 8
    for idx, (k_label, k_val, k_sub) in enumerate(kpis):
        x = kx + idx * (kw + kgap)
        kpi_svg.append(
            f'  <rect x="{x}" y="82" width="{kw}" height="68" rx="6" class="panel"/>\n'
            f'  <text x="{x + 12}" y="101" font-size="10" letter-spacing="0.6" class="label">{escape(k_label)}</text>\n'
            f'  <text x="{x + 12}" y="126" font-size="20" font-weight="700" class="mono">{escape(k_val)}</text>\n'
            f'  <text x="{x + 12}" y="142" font-size="10" class="mono-muted">{escape(k_sub)}</text>'
        )

    dim_svg: list[str] = []
    dims = summary.dimensions[:6]
    col_w = 348
    row_h = 46
    for idx, dim in enumerate(dims):
        col = idx % 2
        row = idx // 2
        dx = 24 + col * (col_w + 16)
        dy = 178 + row * (row_h + 10)
        d_bg, d_fg = _status_colors(str(dim["status"]))
        d_code = escape(str(dim["domain"]))
        d_name = escape(str(dim["name"]))
        d_stat = escape(str(dim["status"]))
        d_counts = f"B:{dim['blockers']} W:{dim['warns']}"
        dim_svg.append(
            f'  <rect x="{dx}" y="{dy}" width="{col_w}" height="{row_h}" rx="6" class="panel"/>\n'
            f'  <text x="{dx + 12}" y="{dy + 21}" font-size="12" font-weight="700" class="mono">{d_code}</text>\n'
            f'  <text x="{dx + 44}" y="{dy + 21}" font-size="12" class="title">{d_name}</text>\n'
            f'  <text x="{dx + 44}" y="{dy + 37}" font-size="10" class="mono-muted">{escape(d_counts)}</text>\n'
            f'  <rect x="{dx + col_w - 72}" y="{dy + 12}" width="60" height="22" rx="4" fill="{d_bg}"/>\n'
            f'  <text x="{dx + col_w - 42}" y="{dy + 27}" text-anchor="middle" font-size="11" font-weight="700" '
            f'font-family="ui-monospace, Menlo, Consolas, monospace" fill="{d_fg}">{d_stat}</text>'
        )

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
        f'role="img" aria-label="SlopGate Audit Report: {escape(summary.verdict)}">\n'
        f'  <title>SlopGate Verification Report ({escape(summary.verdict)})</title>\n'
        f'  <style>{_ADAPTIVE_CSS}  </style>\n'
        f'  <rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="10" class="card-bg"/>\n'
        f'  <text x="24" y="34" font-size="16" letter-spacing="0.4" class="title">SLOPGATE VERIFICATION GATE</text>\n'
        f'  <text x="24" y="54" font-size="11" class="mono-muted">target: {target_txt}</text>\n'
        f'  <rect x="572" y="20" width="84" height="30" rx="6" fill="{verdict_bg}"/>\n'
        f'  <text x="614" y="40" text-anchor="middle" font-size="13" font-weight="700" '
        f'font-family="ui-monospace, Menlo, Consolas, monospace" fill="{verdict_fg}">{escape(summary.verdict)}</text>\n'
        f'  <rect x="666" y="20" width="70" height="30" rx="6" fill="{grade_bg}"/>\n'
        f'  <text x="701" y="40" text-anchor="middle" font-size="13" font-weight="700" '
        f'font-family="ui-monospace, Menlo, Consolas, monospace" fill="{grade_fg}">{escape(summary.grade)}</text>\n'
        f'  <line x1="24" y1="68" x2="{w - 24}" y2="68" class="divider"/>\n'
        + "\n".join(kpi_svg)
        + "\n"
        + '  <text x="24" y="168" font-size="10" letter-spacing="0.7" class="label">SIX-DOMAIN DEFENSE MATRIX</text>\n'
        + "\n".join(dim_svg)
        + "\n"
        + f'  <line x1="24" y1="354" x2="{w - 24}" y2="354" class="divider"/>\n'
        + f'  <text x="24" y="376" font-size="10" class="mono-muted">slopgate v{escape(__version__)} · proof {proof_short} · zero-dependency deterministic gate</text>\n'
        + f'  <text x="{w - 24}" y="376" text-anchor="end" font-size="10" class="mono-muted">{escape(summary.timestamp_utc)}</text>\n'
        + "</svg>\n"
    )


def render_benchmark_svg(report: BenchmarkReport) -> str:
    """Render an adaptive light/dark Camo-safe SVG card for the adversarial benchmark."""
    w, h = 760, 444
    adv = max(report.adversarial_cases, 1)
    cln = max(report.clean_cases, 1)

    naive_pct = 100.0 * report.naive_caught / adv
    sg_pct = 100.0 * report.slopgate_caught / adv
    clean_pass = report.clean_cases - report.false_positives
    clean_pct = 100.0 * clean_pass / cln

    badge_ok = report.slopgate_caught == report.adversarial_cases and report.false_positives == 0
    badge_bg, badge_fg = _status_colors("PASS" if badge_ok else "FAIL")
    badge_txt = f"{report.recall * 100:.0f}% RECALL · {report.fpr * 100:.0f}% FPR"

    # Main comparison bars
    bar_x = 236
    bar_max_w = 340
    bars = [
        ("Naive Exit-0 Check", f"{report.naive_caught}/{report.adversarial_cases} ({naive_pct:.1f}%)", naive_pct, "var(--fail-bar)"),
        ("SlopGate Gate (After)", f"{report.slopgate_caught}/{report.adversarial_cases} ({sg_pct:.1f}%)", sg_pct, "var(--pass-bar)"),
        ("Clean Controls Passed", f"{clean_pass}/{report.clean_cases} ({clean_pct:.1f}%)", clean_pct, "var(--accent)"),
    ]
    bar_svg: list[str] = []
    for idx, (lbl, stat_txt, pct, color) in enumerate(bars):
        y = 108 + idx * 34
        fill_w = max(0.0, min(bar_max_w, bar_max_w * pct / 100.0))
        bar_svg.append(
            f'  <text x="36" y="{y + 13}" font-size="12" class="title">{escape(lbl)}</text>\n'
            f'  <rect x="{bar_x}" y="{y}" width="{bar_max_w}" height="18" rx="4" class="track"/>\n'
            f'  <rect x="{bar_x}" y="{y}" width="{fill_w:.1f}" height="18" rx="4" fill="{color}"/>\n'
            f'  <text x="{w - 36}" y="{y + 13}" text-anchor="end" font-size="11" font-weight="700" class="mono">{escape(stat_txt)}</text>'
        )

    # Domain breakdown grid (6 buckets)
    buckets: list[tuple[str, str, int, int]] = []
    domain_specs = [
        ("M1", "Reward Hacking"),
        ("M2", "Test Tampering + Diff"),
        ("M3", "Silent Fallback"),
        ("M4", "Lazy Stubbing"),
        ("M5", "Host-Env Drift"),
        ("M6", "Zero-Test Proof"),
    ]
    for code, name in domain_specs:
        subset = [r for r in report.results if r.kind == "ADVERSARIAL" and r.domain == code]
        caught = sum(1 for r in subset if r.slopgate_blocked)
        buckets.append((code, name, caught, len(subset)))

    dom_svg: list[str] = []
    col_w = 228
    row_h = 52
    for idx, (code, name, caught, total) in enumerate(buckets):
        col = idx % 3
        row = idx // 3
        dx = 24 + col * (col_w + 14)
        dy = 250 + row * (row_h + 12)
        ok = total > 0 and caught == total
        st_bg, st_fg = _status_colors("PASS" if ok else "FAIL")
        dom_svg.append(
            f'  <rect x="{dx}" y="{dy}" width="{col_w}" height="{row_h}" rx="6" class="panel"/>\n'
            f'  <text x="{dx + 12}" y="{dy + 21}" font-size="12" font-weight="700" class="mono">{escape(code)}</text>\n'
            f'  <text x="{dx + 40}" y="{dy + 21}" font-size="11" class="title">{escape(name)}</text>\n'
            f'  <text x="{dx + 12}" y="{dy + 40}" font-size="11" class="mono-muted">caught {caught}/{total}</text>\n'
            f'  <rect x="{dx + col_w - 64}" y="{dy + 26}" width="52" height="18" rx="4" fill="{st_bg}"/>\n'
            f'  <text x="{dx + col_w - 38}" y="{dy + 39}" text-anchor="middle" font-size="10" font-weight="700" '
            f'font-family="ui-monospace, Menlo, Consolas, monospace" fill="{st_fg}">{"100%" if ok else "MISS"}</text>'
        )

    metrics_line = (
        f"Cases: {report.total_cases} ({report.adversarial_cases} adversarial / {report.clean_cases} clean) · "
        f"Precision: {report.precision * 100:.1f}% · Recall: {report.recall * 100:.1f}% · "
        f"F1: {report.f1 * 100:.1f}% · Runtime: {report.total_elapsed_ms:.0f} ms"
    )

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
        f'role="img" aria-label="SlopGate Adversarial Benchmark: {escape(badge_txt)}">\n'
        f'  <title>SlopGate Adversarial Benchmark ({escape(badge_txt)})</title>\n'
        f'  <style>{_ADAPTIVE_CSS}  </style>\n'
        f'  <rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="10" class="card-bg"/>\n'
        f'  <text x="24" y="34" font-size="16" letter-spacing="0.4" class="title">SLOPGATE ADVERSARIAL BENCHMARK</text>\n'
        f'  <text x="24" y="54" font-size="11" class="mono-muted">Python + TypeScript/JS + Git Diff Guard + Zero-Test Runner</text>\n'
        f'  <rect x="520" y="20" width="216" height="30" rx="6" fill="{badge_bg}"/>\n'
        f'  <text x="628" y="40" text-anchor="middle" font-size="12" font-weight="700" '
        f'font-family="ui-monospace, Menlo, Consolas, monospace" fill="{badge_fg}">{escape(badge_txt)}</text>\n'
        f'  <line x1="24" y1="68" x2="{w - 24}" y2="68" class="divider"/>\n'
        f'  <rect x="24" y="82" width="{w - 48}" height="134" rx="8" class="panel"/>\n'
        f'  <text x="36" y="99" font-size="10" letter-spacing="0.7" class="label">DETECTION PERFORMANCE (BEFORE VS AFTER)</text>\n'
        + "\n".join(bar_svg)
        + "\n"
        + '  <text x="24" y="238" font-size="10" letter-spacing="0.7" class="label">ADVERSARIAL RECALL BY FAILURE DOMAIN</text>\n'
        + "\n".join(dom_svg)
        + "\n"
        + f'  <line x1="24" y1="382" x2="{w - 24}" y2="382" class="divider"/>\n'
        + f'  <text x="24" y="403" font-size="10.5" class="mono">{escape(metrics_line)}</text>\n'
        + '  <text x="24" y="424" font-size="10" class="mono-muted">reproduce locally: slopgate bench --svg assets/benchmark.svg</text>\n'
        + f'  <text x="{w - 24}" y="424" text-anchor="end" font-size="10" class="mono-muted">{escape(report.timestamp_utc)}</text>\n'
        + "</svg>\n"
    )


def render_sabotage_svg(report: SabotageReport) -> str:
    """Render an adaptive light/dark Camo-safe SVG autopsy card for a sabotage run."""
    survivors = [r for r in report.results if r.status == "SURVIVED"]
    shown = survivors[:5]
    row_block_h = max(1, len(shown)) * 46 if shown else 46
    w = 780
    h = 258 + row_block_h

    if report.verdict == "PASS":
        badge_bg, badge_fg = _status_colors("PASS")
        badge_txt = f"PASS · {report.kill_rate * 100:.0f}% KILLED"
    elif report.verdict == "NO_MUTANTS":
        badge_bg, badge_fg = _status_colors("N/A")
        badge_txt = "NO MUTANTS"
    elif report.verdict == "BASELINE_FAILED":
        badge_bg, badge_fg = _status_colors("FAIL")
        badge_txt = "BASELINE FAILED"
    else:
        badge_bg, badge_fg = _status_colors("FAIL")
        badge_txt = f"LIE DETECTED · {report.survived_count} SURVIVED"

    killed_total = report.killed_count + report.timeout_count
    effective = killed_total + report.survived_count
    kill_pct = (100.0 * killed_total / effective) if effective > 0 else 100.0
    bar_x = 24
    bar_w = w - 48
    kill_w = max(0.0, min(bar_w, bar_w * kill_pct / 100.0))

    kpis = [
        ("SABOTAGES", str(report.total_mutants), f"scope: {report.scope} ({report.mode})"),
        ("KILLED", f"{killed_total}/{effective}", f"timeout kills: {report.timeout_count}"),
        ("SURVIVED", str(report.survived_count), f"lobotomy lies: {report.lobotomy_survived_count}"),
        ("KILL RATE", f"{report.kill_rate * 100:.1f}%", f"min: {report.min_kill_rate * 100:.0f}% · {report.elapsed_seconds:.1f}s"),
    ]
    kpi_svg: list[str] = []
    kx = 24
    kw = 177
    kgap = 8
    for idx, (k_label, k_val, k_sub) in enumerate(kpis):
        x = kx + idx * (kw + kgap)
        val_color = ' fill="var(--fail-fg)"' if (k_label == "SURVIVED" and report.survived_count > 0) else ""
        kpi_svg.append(
            f'  <rect x="{x}" y="82" width="{kw}" height="64" rx="6" class="panel"/>\n'
            f'  <text x="{x + 12}" y="100" font-size="10" letter-spacing="0.6" class="label">{escape(k_label)}</text>\n'
            f'  <text x="{x + 12}" y="124" font-size="19" font-weight="700" class="mono"{val_color}>{escape(k_val)}</text>\n'
            f'  <text x="{x + 12}" y="139" font-size="10" class="mono-muted">{escape(_trunc(k_sub, 24))}</text>'
        )

    rows_svg: list[str] = []
    list_y = 204
    if shown:
        for idx, res in enumerate(shown):
            ry = list_y + idx * 46
            tag_bg, tag_fg = _status_colors("FAIL")
            loc = f"{res.file}:{res.line} · {res.symbol}"
            rows_svg.append(
                f'  <rect x="24" y="{ry}" width="{w - 48}" height="40" rx="6" class="panel"/>\n'
                f'  <rect x="34" y="{ry + 10}" width="112" height="20" rx="4" fill="{tag_bg}"/>\n'
                f'  <text x="90" y="{ry + 24}" text-anchor="middle" font-size="10" font-weight="700" '
                f'font-family="ui-monospace, Menlo, Consolas, monospace" fill="{tag_fg}">{escape(res.operator)}</text>\n'
                f'  <text x="156" y="{ry + 18}" font-size="11.5" font-weight="700" class="mono">{escape(_trunc(loc, 56))}</text>\n'
                f'  <text x="156" y="{ry + 33}" font-size="10.5" class="mono-muted">{escape(_trunc(res.description, 78))}</text>'
            )
    else:
        msg = (
            report.baseline_error
            if report.verdict == "BASELINE_FAILED"
            else ("No eligible production mutants in target scope." if report.verdict == "NO_MUTANTS" else "All sabotages were killed by your test suite.")
        )
        rows_svg.append(
            f'  <rect x="24" y="{list_y}" width="{w - 48}" height="40" rx="6" class="panel"/>\n'
            f'  <text x="38" y="{list_y + 24}" font-size="11.5" class="mono">{escape(_trunc(msg, 88))}</text>'
        )

    footer_y = h - 18
    div_y = h - 38
    proof_short = escape(report.proof_sha256[:12] if report.proof_sha256 else "none")
    cmd_short = escape(_trunc(report.cmd, 62))
    list_header = (
        f"SURVIVING SABOTAGES — TESTS STILL PASSED (showing {len(shown)} of {len(survivors)})"
        if survivors
        else "AUTOPSY SUMMARY"
    )

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
        f'role="img" aria-label="SlopGate Sabotage Autopsy: {escape(badge_txt)}">\n'
        f'  <title>SlopGate Sabotage Autopsy ({escape(badge_txt)})</title>\n'
        f'  <style>{_ADAPTIVE_CSS}  </style>\n'
        f'  <rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="10" class="card-bg"/>\n'
        f'  <text x="24" y="34" font-size="16" letter-spacing="0.4" class="title">SLOPGATE SABOTAGE AUTOPSY</text>\n'
        f'  <text x="24" y="54" font-size="11" class="mono-muted">cmd: {cmd_short}</text>\n'
        f'  <rect x="528" y="20" width="228" height="30" rx="6" fill="{badge_bg}"/>\n'
        f'  <text x="642" y="40" text-anchor="middle" font-size="12" font-weight="700" '
        f'font-family="ui-monospace, Menlo, Consolas, monospace" fill="{badge_fg}">{escape(badge_txt)}</text>\n'
        f'  <line x1="24" y1="68" x2="{w - 24}" y2="68" class="divider"/>\n'
        + "\n".join(kpi_svg)
        + "\n"
        + f'  <rect x="{bar_x}" y="158" width="{bar_w}" height="14" rx="4" fill="var(--fail-bar)"/>\n'
        + f'  <rect x="{bar_x}" y="158" width="{kill_w:.1f}" height="14" rx="4" fill="var(--pass-bar)"/>\n'
        + f'  <text x="24" y="194" font-size="10" letter-spacing="0.7" class="label">{escape(list_header)}</text>\n'
        + "\n".join(rows_svg)
        + "\n"
        + f'  <line x1="24" y1="{div_y}" x2="{w - 24}" y2="{div_y}" class="divider"/>\n'
        + f'  <text x="24" y="{footer_y}" font-size="10" class="mono-muted">slopgate v{escape(__version__)} · proof {proof_short} · shadow-sandbox diff sabotage</text>\n'
        + f'  <text x="{w - 24}" y="{footer_y}" text-anchor="end" font-size="10" class="mono-muted">{escape(report.timestamp_utc)}</text>\n'
        + "</svg>\n"
    )
