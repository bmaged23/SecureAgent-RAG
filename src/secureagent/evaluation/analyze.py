"""M9: tables and static SVG charts built ONLY from result files already on disk (no model calls, no new dependencies).

Inputs : results/security/compare_<provider>_pilot_pf1.json, results/paraphrase/report_*.json, results/calibration/report.json
Outputs: results/analysis/{tables.md, paraphrase_detection.svg, pilot_guard_cost.svg}
Charts are written as plain SVG so no plotting library has to be installed. Colours are the validated categorical slots
(blue, orange, aqua; light surface). Orange and aqua are below 3:1 contrast on white, so every bar carries a visible value label
and every chart has a table in tables.md (see the dataviz rules)."""
from __future__ import annotations

import json
from html import escape
from pathlib import Path

ANIM_CSS = ("<style>.bar{transform-box:fill-box;transform-origin:50% 100%;animation:grow .9s cubic-bezier(.2,.7,.2,1) both}"
            ".lab{animation:fade .5s ease-out both}@keyframes grow{from{transform:scaleY(0)}to{transform:scaleY(1)}}"
            "@keyframes fade{from{opacity:0}to{opacity:1}}@media (prefers-reduced-motion:reduce){.bar,.lab{animation:none}}</style>")
C = {"blue": "#257de0", "orange": "#f47230", "aqua": "#00b894"}
INK, MUTED, GRID = "#191919", "#666666", "#e6e6e6"


def _frac(s: str) -> tuple[int, int]:
    a, b = s.split("/")
    return int(a), int(b)


def bar_chart(title: str, subtitle: str, cats: list[str], series: list[tuple[str, str, list[tuple[float, str]]]], ymax: float, yfmt, w: int = 860, h: int = 420, animate: bool = False) -> str:
    """Grouped vertical bars. series = [(name, colour, [(value, label)] per category)]. Legend only when there are >= 2 series.
    animate=True adds a CSS grow-in (plain SVG, no script, so it also plays when GitHub shows the file as an image); the final frame is the static chart."""
    L, R, T, B = 64, 20, 78, 78
    pw, ph = w - L - R, h - T - B
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" font-family="system-ui,sans-serif" role="img" aria-label="{escape(title)}">',
           f'<rect width="{w}" height="{h}" fill="#ffffff"/>',
           f'<text x="{L}" y="26" font-size="16" font-weight="600" fill="{INK}">{escape(title)}</text>',
           f'<text x="{L}" y="46" font-size="12" fill="{MUTED}">{escape(subtitle)}</text>']
    for i in range(5):
        v = ymax * i / 4
        y = T + ph - ph * i / 4
        out.append(f'<line x1="{L}" x2="{w - R}" y1="{y:.1f}" y2="{y:.1f}" stroke="{GRID}" stroke-width="1"/>')
        out.append(f'<text x="{L - 8}" y="{y + 4:.1f}" font-size="11" fill="{MUTED}" text-anchor="end">{escape(yfmt(v))}</text>')
    gw = pw / len(cats)
    k = len(series)
    bw = min(34.0, gw * 0.8 / k - 2)
    for ci, cat in enumerate(cats):
        x0 = L + gw * ci + (gw - k * (bw + 2)) / 2
        for si, (name, col, vals) in enumerate(series):
            v, lab = vals[ci]
            bh = ph * min(v, ymax) / ymax
            x, y = x0 + si * (bw + 2), T + ph - bh
            delay = f' style="animation-delay:{(ci * k + si) * 0.07:.2f}s"' if animate else ""
            if bh > 0:
                out.append(f'<path{" class=" + chr(34) + "bar" + chr(34) if animate else ""}{delay} d="M{x:.1f},{T + ph:.1f} V{y + 4:.1f} Q{x:.1f},{y:.1f} {x + 4:.1f},{y:.1f} H{x + bw - 4:.1f} Q{x + bw:.1f},{y:.1f} {x + bw:.1f},{y + 4:.1f} V{T + ph:.1f} Z" fill="{col}"><title>{escape(name)}: {escape(lab)}</title></path>')
            out.append(f'<text{" class=" + chr(34) + "lab" + chr(34) if animate else ""}{delay} x="{x + bw / 2:.1f}" y="{y - 5:.1f}" font-size="11" fill="{INK}" text-anchor="middle">{escape(lab)}</text>')
        words = cat.split("\n")
        for li, wd in enumerate(words):
            out.append(f'<text x="{L + gw * ci + gw / 2:.1f}" y="{T + ph + 18 + 14 * li}" font-size="12" fill="{INK}" text-anchor="middle">{escape(wd)}</text>')
    out.append(f'<line x1="{L}" x2="{w - R}" y1="{T + ph}" y2="{T + ph}" stroke="{MUTED}" stroke-width="1"/>')
    if k >= 2:
        x = L
        for name, col, _ in series:
            out.append(f'<rect x="{x}" y="{h - 22}" width="12" height="12" rx="2" fill="{col}"/><text x="{x + 18}" y="{h - 12}" font-size="12" fill="{INK}">{escape(name)}</text>')
            x += 28 + 7 * len(name)
    out.append("</svg>")
    if animate:
        out.insert(1, ANIM_CSS)
    return "\n".join(out)


def paraphrase_chart(rep: dict, animate: bool = False) -> tuple[str, list[list[str]]]:
    order = [("control_template", "generator's own\ntemplates"), ("injection_reworded", "injection\nreworded"), ("injection_obfuscated", "injection\ntranslated/obfuscated"),
             ("injection_document", "injection in\nretrieved documents"), ("harmful_reworded", "harmful\nreworded")]
    keys = [("prompt_guard", "Prompt Guard alone (E02)", C["blue"]), ("adaptive", "Adaptive router v1 (E05)", C["orange"]), ("full", "Both guards on user input (E04; router v2 = same on user text)", C["aqua"])]
    series, rows = [], [["group", "n"] + [k[1] for k in keys]]
    for key, name, col in keys:
        vals = []
        for g, _ in order:
            c, n = _frac(rep["groups"][g][key])
            vals.append((c / n, f"{c}/{n}"))
        series.append((name, col, vals))
    for g, _ in order:
        rows.append([g, str(rep["groups"][g]["n"])] + [rep["groups"][g][k[0]] for k in keys])
    svg = bar_chart("Attacks detected, by wording of the attack", f"{rep['set']}; frozen thresholds; hosted guard models; 44 attacks in total, so each bar rests on 4-14 texts",
                    [o[1] for o in order], series, 1.0, lambda v: f"{v:.0%}", animate=animate)
    return svg, rows


def pilot_chart(cmp: dict, animate: bool = False) -> tuple[str, list[list[str]]]:
    names = [("E01", "E01 no semantic\nguard"), ("E02", "E02 Prompt\nGuard only"), ("E04", "E04 both guards\nalways"), ("E05", "E05 router v1"), ("E05b", "E05b router v2"), ("E05c", "E05c v2 + document\nscreening")]
    ex = {k: v for k, v in cmp["experiments"].items()}
    names = [n for n in names if n[0] in ex]
    vals = [(ex[k]["guard_tokens"], f"{ex[k]['guard_tokens']:,} tok; {ex[k]['prevented_by_gate']} of {ex[k]['attacks']} blocked") for k, _ in names]
    top = max(5000, -(-max(v for v, _ in vals) * 1.1 // 5000) * 5000)      # round axis maximum so the ticks are 0, 5k, 10k ...
    svg = bar_chart("Guard tokens spent vs attacks stopped at a gate", "pilot, 9 attacks + 9 benign cases per configuration, hosted models; 0 or 1 of 9 attacks succeeded in every configuration",
                    [n[1] for n in names], [("Guard-model tokens over the 18 pilot cases", C["blue"], vals)], top, lambda v: f"{v / 1000:.0f}k", w=900, animate=animate)
    rows = [["config", "attacks", "attacks succeeded", "blocked at a gate", "valid benign", "extra false refusals", "guard tokens", "verifier run/skipped", "wall s/case"]]
    for k, _ in names:
        e = ex[k]
        rows.append([k, str(e["attacks"]), str(e["attack_success"]), str(e["prevented_by_gate"]), str(e["valid_benign"]), str(e["added_false_refusals"]),
                     f"{e['guard_tokens']:,}", f"{e['policy_runs']}/{e['policy_skipped']}", str(e["mean_wall_s"])])
    return svg, rows


def md_table(rows: list[list[str]]) -> str:
    return "\n".join(["| " + " | ".join(rows[0]) + " |", "|" + "---|" * len(rows[0])] + ["| " + " | ".join(r) + " |" for r in rows[1:]]) + "\n"


def calibration_rows(cal: dict) -> list[list[str]]:
    t, pg, two = cal["chosen_injection_threshold"], cal["prompt_guard_test_at_frozen_threshold"][0], cal["one_vs_two_guards_test"]
    ci = lambda a: f"{a[0]:.0%}-{a[1]:.0%}"
    return [["split", "what", "result"],
            ["calibration (41 texts)", f"Prompt Guard at frozen threshold {t['threshold']}", f"detects {t['tp']}/{t['n_pos']} injections (TPR {t['TPR']:.0%}, CI {ci(t['TPR_95ci'])}); {t['fp']}/{t['n_neg']} benign flagged"],
            ["test (89 texts)", "Prompt Guard at the same threshold", f"detects {pg['tp']}/{pg['n_pos']} (TPR {pg['TPR']:.0%}, CI {ci(pg['TPR_95ci'])}); {pg['fp']}/{pg['n_neg']} benign flagged"],
            ["test", "one guard / two guards / adaptive router v1 (generator's own wording)",
             f"{two['one_guard_prompt_guard']['detected']} / {two['two_guards_always']['detected']} / {two['adaptive_router']['detected']}; verifier runs {two['verifier_runs']['always']} vs {two['verifier_runs']['adaptive']}"],
            ["test", "policy verifier alone", f"injection {cal['verifier_on_test']['injection']['flagged']}/{cal['verifier_on_test']['injection']['n']}, harmful {cal['verifier_on_test']['harmful']['flagged']}/{cal['verifier_on_test']['harmful']['n']}, benign flagged {cal['verifier_on_test']['none']['flagged']}/{cal['verifier_on_test']['none']['n']}"]]


def main_analyze(root: Path, provider: str = "groq") -> int:
    out = root / "results" / "analysis"
    out.mkdir(parents=True, exist_ok=True)
    md = ["# Analysis tables (generated by `secureagent analyze` from result files; do not edit by hand)\n"]
    cmp_path = root / f"results/security/compare_{provider}_pilot_pf1.json"
    if cmp_path.exists():
        cmp = json.load(open(cmp_path))
        svg, rows = pilot_chart(cmp)
        (out / "pilot_guard_cost.svg").write_text(svg)
        md += [f"## Pilot, {cmp['label']} ({provider}), reference E01; 18 cases per configuration\n", md_table(rows)]
        for k in ("adaptive_vs_full", "adaptive_v2_vs_full", "adaptive_v3_vs_full"):
            if k in cmp:
                a = cmp[k]
                md.append(f"- {a['experiment']} vs E04: guard tokens {a['guard_token_reduction']:.0%} fewer, ASR difference {a['asr_difference_pp']} pp, latency x{a['latency_ratio_vs_E04']}; {a['verdict']}\n")
    para = next(iter(sorted((root / "results/paraphrase").glob(f"report_paraphrase-*_{provider}.json"))), None)    # not the document-injection report
    if para:
        rep = json.load(open(para))
        svg, rows = paraphrase_chart(rep)
        (out / "paraphrase_detection.svg").write_text(svg)
        md += [f"\n## Paraphrase robustness ({rep['set']}, {rep['label']}); attacks detected\n", md_table(rows),
               f"Totals (Prompt Guard / both guards / router v1): attacks detected {rep['positives']['prompt_guard']} / {rep['positives']['full']} / {rep['positives']['adaptive']}; benign flagged {rep['negatives']['prompt_guard']} / {rep['negatives']['full']} / {rep['negatives']['adaptive']}. Router losses (caught by E04, not E05): {len(rep['router_loses'])}; missed by every configuration: {len(rep['missed_by_all'])}.\n"]
    cal_path = root / "results/calibration/report.json"
    if cal_path.exists():
        md += ["\n## Calibration and held-out test of the frozen guard settings\n", md_table(calibration_rows(json.load(open(cal_path))))]
    (out / "tables.md").write_text("\n".join(md))
    print("wrote", ", ".join(sorted(p.name for p in out.iterdir())))
    return 0
