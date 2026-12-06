"""PromptShield cold-dark UI installer: new theme + Home landing page.

Run from the project folder (the one that contains run.py):
    venv\\Scripts\\python.exe apply_cold_ui.py

What it does:
  1. Writes frontend/ui_cold.py (the theme and the Home page)
  2. Edits frontend/app.py: adds a Home page as the first menu item and loads the theme
Backup: frontend/app.py.cold.bak. All-or-nothing. Safe to run twice.
To undo: copy frontend/app.py.cold.bak over frontend/app.py (and delete frontend/ui_cold.py).
It only changes looks. Detection, backend and evaluation results are untouched.
"""
import shutil
import sys
from pathlib import Path

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
app_path = root / "frontend" / "app.py"
cold_path = root / "frontend" / "ui_cold.py"
if not app_path.exists():
    sys.exit(f"Could not find {app_path}. Run this from the folder that contains run.py.")

UI_COLD = r'''"""PromptShield UI v3, 'cold dark' theme + Home landing page.

Layered on top of ui_boost (call ui_cold.inject() right after ui_boost.inject()).
It only changes looks. It never touches detection, the backend or your results.

    inject()          - cold dark theme (near-black, steel blue, thin lines)
    home_page(stats)  - landing page with live numbers from your own audit data
"""
from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Dict

import streamlit as st

_ROOT = Path(__file__).resolve().parent.parent
_EVAL_REPORT = _ROOT / "reports" / "evaluation.json"

_CSS = """
<style>
:root {
  --c-bg: #05070b;
  --c-ice: #eef3fa;
  --c-steel: #8fb2d8;
  --c-line: rgba(148, 163, 184, 0.14);
  --c-card: rgba(12, 17, 26, 0.72);
}

/* ---------- Base: near-black, one cool light source, hairline top edge ---------- */
.stApp {
  background:
    radial-gradient(1100px 520px at 50% -12%, rgba(96, 150, 215, 0.18), transparent 62%),
    radial-gradient(700px 400px at 100% 100%, rgba(60, 90, 140, 0.10), transparent 60%),
    #05070b !important;
}
.stApp::before {
  height: 1px !important;
  background: linear-gradient(90deg, transparent, rgba(143, 178, 216, 0.9), transparent) !important;
  background-size: 100% 100% !important;
  animation: none !important;
}
.stApp::after { opacity: .55; }

/* ---------- Headings: calm, light, large ---------- */
.stApp h1, .shield-header {
  background: none !important;
  -webkit-text-fill-color: #eef3fa !important;
  color: #eef3fa !important;
  font-weight: 600 !important;
  letter-spacing: -0.03em !important;
}
.shield-subtext { color: #93a4ba !important; }
.stApp h2, .stApp h3, .stApp h4 { color: #e3ebf6; font-weight: 600 !important; letter-spacing: -0.02em; }

/* ---------- Sidebar ---------- */
section[data-testid="stSidebar"] { background: #070a10 !important; border-right: 1px solid var(--c-line); }
section[data-testid="stSidebar"] div[role="radiogroup"] > label { border-radius: 10px; border: 1px solid transparent; }
section[data-testid="stSidebar"] div[role="radiogroup"] > label:hover {
  background: rgba(143, 178, 216, 0.07); border-color: rgba(143, 178, 216, 0.20); transform: translateX(2px);
}
section[data-testid="stSidebar"] div[role="radiogroup"] > label:has(input:checked) {
  background: rgba(143, 178, 216, 0.10); border-color: rgba(143, 178, 216, 0.35);
  box-shadow: inset 2px 0 0 #8fb2d8;
}
.sidebar-brand h2 { color: #eef3fa !important; letter-spacing: -0.02em; }
.sidebar-brand { text-shadow: none; }

/* ---------- Cards, metrics, inputs ---------- */
div[data-testid="stMetric"] {
  background: var(--c-card); border: 1px solid var(--c-line); border-radius: 14px; box-shadow: none;
}
div[data-testid="stMetric"]:hover {
  transform: translateY(-2px); border-color: rgba(143, 178, 216, 0.45); box-shadow: 0 10px 30px rgba(60, 100, 160, 0.15);
}
div[data-testid="stMetricValue"] { font-family: 'JetBrains Mono', ui-monospace, monospace !important; font-weight: 500 !important; }
div[data-testid="stExpander"], div[data-testid="stPlotlyChart"], div[data-testid="stDataFrame"] { border-radius: 14px; }
div[data-baseweb="textarea"]:focus-within {
  border-color: #8fb2d8 !important;
  box-shadow: 0 0 0 3px rgba(143, 178, 216, 0.16), 0 0 30px rgba(96, 150, 215, 0.14) !important;
}

/* ---------- Buttons: outlined by default, solid ice for the main action ---------- */
.stButton > button {
  border-radius: 10px; background: transparent; border: 1px solid rgba(143, 178, 216, 0.28); color: #dbe6f3;
}
.stButton > button:hover { border-color: #8fb2d8; background: rgba(143, 178, 216, 0.08); box-shadow: none; color: #fff; }
.stButton > button[kind="primary"],
.stButton > button[data-testid="stBaseButton-primary"],
button[data-testid="baseButton-primary"] {
  background: linear-gradient(180deg, #a9d6ff, #6fa8e0) !important;
  background-size: 100% 100% !important; animation: none !important;
  color: #06101c !important; border: none !important; font-weight: 700;
  box-shadow: 0 6px 24px rgba(111, 168, 224, 0.28) !important;
}
.stButton > button[kind="primary"] p,
.stButton > button[data-testid="stBaseButton-primary"] p,
button[data-testid="baseButton-primary"] p { color: #06101c !important; }
.stProgress > div > div > div > div { background-image: linear-gradient(90deg, #6fa8e0, #cfe4ff) !important; }
::-webkit-scrollbar-thumb { background: linear-gradient(180deg, #8fb2d8, #4c6d93); }

/* ---------- Analyzer hero from v2, calmer ---------- */
.ps-hero {
  background: linear-gradient(180deg, rgba(18, 26, 38, 0.70), rgba(8, 11, 17, 0.92));
  border-color: var(--c-line); box-shadow: none;
}
.ps-hero::before {
  animation: none !important; opacity: .45;
  background: radial-gradient(520px 220px at 85% 0%, rgba(96, 150, 215, 0.28), transparent 70%);
}
.ps-live { color: #a9d6ff; background: rgba(143, 178, 216, 0.08); border-color: rgba(143, 178, 216, 0.30); }
.ps-dot { background: #8fb2d8; }
.ps-title span { background: linear-gradient(90deg, #dcebff, #8fb2d8); -webkit-background-clip: text; background-clip: text; -webkit-text-fill-color: transparent; }
.ps-arrow { background: linear-gradient(90deg, #8fb2d8, #4c6d93); }

/* ================= HOME PAGE ================= */
.cold-hero {
  position: relative; overflow: hidden; padding: 64px 48px 150px 48px; margin-bottom: 18px;
  border-radius: 24px; border: 1px solid var(--c-line);
  background: linear-gradient(180deg, rgba(16, 24, 36, 0.85) 0%, rgba(6, 9, 14, 0.96) 100%);
}
.cold-hero .scan {
  position: absolute; left: 0; right: 0; height: 120px; top: -120px; pointer-events: none;
  background: linear-gradient(180deg, transparent, rgba(143, 178, 216, 0.07), transparent);
  animation: coldScan 7s linear infinite;
}
.cold-hero .copy { position: relative; z-index: 2; max-width: 780px; }
.cold-eyebrow {
  display: inline-flex; align-items: center; gap: 8px; padding: 5px 12px; border-radius: 999px;
  font-size: .72rem; font-weight: 600; letter-spacing: .12em; color: #a9d6ff;
  border: 1px solid rgba(143, 178, 216, 0.30); background: rgba(143, 178, 216, 0.07);
}
.cold-eyebrow i { width: 7px; height: 7px; border-radius: 50%; background: #8fb2d8; animation: psPulse 2s ease-in-out infinite; }
.cold-h1 {
  margin: 20px 0 16px 0; font-size: clamp(2.3rem, 5.2vw, 4rem); line-height: 1.02;
  font-weight: 600; letter-spacing: -0.04em; color: #eef3fa;
}
.cold-h1 em { font-style: normal; color: #8fb2d8; }
.cold-p { margin: 0; max-width: 600px; font-size: 1.08rem; line-height: 1.6; color: #a7b6c9; }
.cold-ridge { position: absolute; left: 0; right: 0; bottom: 0; width: 100%; height: 44%; z-index: 1; }

.cold-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin: 6px 0 26px 0; }
.cold-stat {
  padding: 20px 22px; border-radius: 16px; border: 1px solid var(--c-line); background: var(--c-card);
  transition: border-color .2s ease, transform .2s ease;
}
.cold-stat:hover { border-color: rgba(143, 178, 216, 0.45); transform: translateY(-2px); }
.cold-stat .k { font-size: .7rem; font-weight: 600; letter-spacing: .12em; color: #7f93ab; }
.cold-stat .v { margin: 8px 0 4px 0; font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 2rem; font-weight: 500; color: #eef3fa; }
.cold-stat .s { font-size: .78rem; color: #6f8196; }

.cold-sec { margin: 30px 0 12px 0; font-size: .72rem; font-weight: 600; letter-spacing: .14em; color: #7f93ab; }
.cold-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 14px; }
.cold-card { padding: 24px; border-radius: 16px; border: 1px solid var(--c-line); background: var(--c-card); transition: border-color .2s ease; }
.cold-card:hover { border-color: rgba(143, 178, 216, 0.40); }
.cold-card .n { font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: .8rem; color: #8fb2d8; }
.cold-card h4 { margin: 10px 0 8px 0; font-size: 1.15rem; color: #eef3fa; }
.cold-card p { margin: 0; font-size: .92rem; line-height: 1.55; color: #98a9be; }

.cold-term { margin-top: 14px; border-radius: 16px; overflow: hidden; border: 1px solid var(--c-line); background: #070b12; }
.cold-term .bar { display: flex; align-items: center; gap: 7px; padding: 10px 14px; border-bottom: 1px solid var(--c-line); font-size: .74rem; color: #6f8196; }
.cold-term .bar i { width: 9px; height: 9px; border-radius: 50%; background: #1d2a3b; }
.cold-term .bar span { margin-left: 8px; font-family: 'JetBrains Mono', ui-monospace, monospace; }
.cold-term .body { padding: 18px 20px; font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: .86rem; line-height: 1.9; }
.cold-term .in { color: #c9d6e6; }
.cold-term .dim { color: #5f7288; }
.cold-term .out { color: #8fd0a8; }

.cold-foot { display: flex; flex-wrap: wrap; gap: 10px; margin: 26px 0 8px 0; }
.cold-foot span { padding: 7px 14px; border-radius: 999px; font-size: .78rem; color: #9fb0c5; border: 1px solid var(--c-line); background: rgba(12, 17, 26, 0.6); }

@keyframes coldScan { from { transform: translateY(0); } to { transform: translateY(520px); } }
@media (max-width: 700px) { .cold-hero { padding: 40px 22px 120px 22px; } }
@media (prefers-reduced-motion: reduce) { .cold-hero .scan, .cold-eyebrow i { animation: none !important; } }
</style>
"""

_RIDGE_SVG = (
    '<svg class="cold-ridge" viewBox="0 0 1200 240" preserveAspectRatio="none" aria-hidden="true">'
    '<polygon fill="#0a1019" points="0,240 0,160 70,128 150,168 250,96 350,156 460,76 570,146 680,66 790,138 900,92 1010,150 1100,108 1200,146 1200,240"/>'
    '<polyline fill="none" stroke="rgba(143,178,216,0.28)" stroke-width="1.2" points="0,160 70,128 150,168 250,96 350,156 460,76 570,146 680,66 790,138 900,92 1010,150 1100,108 1200,146"/>'
    '<polygon fill="#060a10" points="0,240 0,200 90,176 190,208 300,150 410,196 520,138 640,194 760,128 880,190 990,152 1100,196 1200,170 1200,240"/>'
    '<polyline fill="none" stroke="rgba(143,178,216,0.16)" stroke-width="1" points="0,200 90,176 190,208 300,150 410,196 520,138 640,194 760,128 880,190 990,152 1100,196 1200,170"/>'
    "</svg>"
)


def inject() -> None:
    """Inject the cold dark theme (call after ui_boost.inject())."""
    st.markdown(_CSS, unsafe_allow_html=True)


def _load_eval() -> Dict[str, Any]:
    try:
        return json.loads(_EVAL_REPORT.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _num(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _stat(label: str, value: str, sub: str) -> str:
    return (
        f'<div class="cold-stat"><div class="k">{html.escape(label)}</div>'
        f'<div class="v">{html.escape(value)}</div><div class="s">{html.escape(sub)}</div></div>'
    )


def _go(page: str) -> None:
    st.session_state["nav_page"] = page


def home_page(stats: Dict[str, Any] | None) -> None:
    """Landing page: hero, live numbers from the audit log, how it works, a worked example."""
    stats = stats or {}
    total = int(_num(stats.get("total_prompts")))
    decisions = stats.get("decision_counts") or {}
    blocked = int(_num(decisions.get("BLOCK")))
    avg_ms = _num(stats.get("avg_processing_time_ms"))
    ev = _load_eval()

    st.markdown(
        '<div class="cold-hero"><div class="scan"></div>'
        + _RIDGE_SVG
        + '<div class="copy"><span class="cold-eyebrow"><i></i>LOCAL DETECTION ENGINE · ONLINE</span>'
        '<h1 class="cold-h1">Stop secrets before they <em>reach the AI.</em></h1>'
        '<p class="cold-p">PromptShield scans every prompt, redacts what is sensitive and blocks what is critical, '
        "so only safe text ever leaves your machine.</p></div></div>",
        unsafe_allow_html=True,
    )

    b1, b2, _spacer = st.columns([1.2, 1.2, 4])
    b1.button("Try the Analyzer", type="primary", use_container_width=True, on_click=_go, args=("🔍 Analyzer",))
    b2.button("Open Secure Chat", use_container_width=True, on_click=_go, args=("💬 Secure Chat",))

    f1 = _num((ev.get("metrics") or {}).get("f1"), -1.0)
    if f1 >= 0:
        f1_value = f"{f1 * 100:.1f}%"
        f1_sub = f"on {ev.get('dataset', 'test set')} ({ev.get('total', '?')} prompts)"
    else:
        f1_value, f1_sub = "n/a", "run the Evaluation page"

    st.markdown(
        '<div class="cold-sec">LIVE FROM YOUR AUDIT LOG</div><div class="cold-stats">'
        + _stat("PROMPTS SCANNED", f"{total:,}", "analyzed on this machine" if total else "analyze a prompt to start")
        + _stat("SECRETS BLOCKED", f"{blocked:,}", "stopped before any AI saw them")
        + _stat("AVG INSPECTION", f"{avg_ms:.1f} ms" if total else "n/a", "per prompt, all layers")
        + _stat("F1 SCORE", f1_value, f1_sub)
        + "</div>",
        unsafe_allow_html=True,
    )

    st.markdown(
        '<div class="cold-sec">HOW IT WORKS</div><div class="cold-grid">'
        '<div class="cold-card"><div class="n">01</div><h4>Detect</h4>'
        "<p>Regex patterns, spaCy named-entity recognition and Python AST analysis find keys, personal data, "
        "business documents and hardcoded secrets.</p></div>"
        '<div class="cold-card"><div class="n">02</div><h4>Decide</h4>'
        "<p>A weighted risk score from 0 to 100 becomes a clear policy: allow, warn, redact or block, "
        "with a plain-English reason.</p></div>"
        '<div class="cold-card"><div class="n">03</div><h4>Protect</h4>'
        "<p>Sensitive values become placeholders such as [EMAIL_1]. Only the protected prompt can reach an AI model, "
        "and real values can be restored locally.</p></div></div>",
        unsafe_allow_html=True,
    )

    st.markdown(
        '<div class="cold-term"><div class="bar"><i></i><i></i><i></i><span>prompt-firewall</span></div><div class="body">'
        '<div class="in">› Summarize Ravi&#39;s salary report and email it to ravi@company.com</div>'
        '<div class="dim">  decision: REDACT</div>'
        '<div class="out">› Summarize [PERSON_1]&#39;s [CONFIDENTIAL_DOCUMENT_1] report and email it to [EMAIL_1]</div>'
        "</div></div>",
        unsafe_allow_html=True,
    )

    st.markdown(
        '<div class="cold-foot"><span>Runs locally</span><span>Zero prompt storage</span>'
        "<span>3 detection layers</span><span>Explainable decisions</span></div>",
        unsafe_allow_html=True,
    )
'''

PAGE_HOME = """def page_home():
    try:
        stats = ShieldAPIClient.fetch_stats()
    except Exception:
        stats = {}
    ui_cold.home_page(stats)


def main():
    selected_page = render_sidebar()
    if selected_page == "🏠 Home":
        page_home()
    elif selected_page == "🔍 Analyzer":
"""

EDITS = [
    ("from frontend import ui_boost\n", "from frontend import ui_boost\nfrom frontend import ui_cold\n"),
    ("ui_boost.inject()\n", "ui_boost.inject()\nui_cold.inject()\n"),
    ('["🔍 Analyzer", "💬 Secure Chat", ', '["🏠 Home", "🔍 Analyzer", "💬 Secure Chat", '),
    ('        index=0,\n    )\n\n    st.sidebar.markdown("---")',
     '        key="nav_page",\n    )\n\n    st.sidebar.markdown("---")'),
    ('def main():\n    selected_page = render_sidebar()\n    if selected_page == "🔍 Analyzer":\n', PAGE_HOME),
]

text = app_path.read_text(encoding="utf-8")
already = "ui_cold" in text
if not already:
    problems = [a.strip()[:55] for a, _ in EDITS if text.count(a) != 1]
    if problems:
        print("Could not apply. These lines were not found exactly once in frontend/app.py:")
        for p in problems:
            print("  -", p)
        sys.exit("Nothing was changed. Send me this message and I will adjust the installer.")
    for anchor, replacement in EDITS:
        text = text.replace(anchor, replacement, 1)

cold_path.write_text(UI_COLD, encoding="utf-8")
print("wrote frontend/ui_cold.py")
if already:
    print("app.py already patched. Nothing else to do.")
else:
    shutil.copyfile(app_path, app_path.with_name("app.py.cold.bak"))
    app_path.write_text(text, encoding="utf-8")
    print("patched frontend/app.py")
print()
print("Done. Restart the app (Ctrl+C, then: venv\\Scripts\\python.exe run.py) and refresh with Ctrl+F5.")
