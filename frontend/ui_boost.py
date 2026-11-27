"""PromptShield UI v2: premium theme + visual components for the Streamlit frontend.

Functions used by frontend/app.py (wired in by apply_cooler_ui.py):
    inject()        - injects the theme CSS (call once, right after the base CSS)
    hero()          - animated hero banner for the Analyzer page
    insight_row()   - decision banner + risk gauge + animated pipeline + entity chips
    on_result()     - pop-up toast when an analysis finishes

It only adds visuals. It never changes detection logic.
"""
from __future__ import annotations

import html
from collections import Counter
from typing import Any, Dict, List

import plotly.graph_objects as go
import streamlit as st

_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap');

:root {
  --ps-bg: #070b16;
  --ps-card: rgba(15, 23, 42, 0.62);
  --ps-border: rgba(148, 163, 184, 0.16);
  --ps-cyan: #22d3ee;
  --ps-indigo: #818cf8;
  --ps-purple: #c084fc;
  --ps-text: #e2e8f0;
  --ps-muted: #94a3b8;
}

/* ---------- Background: soft glow + faint grid ---------- */
.stApp {
  background:
    radial-gradient(1100px 520px at 8% -8%, rgba(34, 211, 238, 0.16), transparent 60%),
    radial-gradient(900px 480px at 100% 0%, rgba(168, 85, 247, 0.18), transparent 55%),
    radial-gradient(800px 500px at 50% 110%, rgba(99, 102, 241, 0.12), transparent 60%),
    var(--ps-bg) !important;
}
.stApp::before {
  content: "";
  position: fixed; top: 0; left: 0; right: 0; height: 3px;
  background: linear-gradient(90deg, #22d3ee, #8b5cf6, #ec4899, #22d3ee);
  background-size: 300% 100%;
  animation: psShift 8s linear infinite;
  z-index: 999999;
}
.stApp::after {
  content: "";
  position: fixed; inset: 0; pointer-events: none; z-index: 0;
  background-image:
    linear-gradient(rgba(148, 163, 184, 0.03) 1px, transparent 1px),
    linear-gradient(90deg, rgba(148, 163, 184, 0.03) 1px, transparent 1px);
  background-size: 48px 48px;
  -webkit-mask-image: radial-gradient(ellipse at 50% 0%, black 25%, transparent 75%);
  mask-image: radial-gradient(ellipse at 50% 0%, black 25%, transparent 75%);
}

header[data-testid="stHeader"] { background: transparent !important; }
#MainMenu, footer { visibility: hidden; }
.block-container { padding-top: 2.2rem !important; max-width: 1320px !important; }

/* ---------- Typography ---------- */
.stApp, .stApp p, .stApp label, .stApp li,
.stApp h1, .stApp h2, .stApp h3, .stApp h4,
.stApp textarea, .stApp input, .stApp button p {
  font-family: 'Inter', system-ui, sans-serif !important;
}
.stApp h1 {
  background: linear-gradient(90deg, #22d3ee 0%, #818cf8 50%, #c084fc 100%);
  -webkit-background-clip: text; background-clip: text;
  -webkit-text-fill-color: transparent;
  font-weight: 800 !important; letter-spacing: -0.02em;
}
.stApp h2, .stApp h3 { color: var(--ps-text); font-weight: 700 !important; letter-spacing: -0.01em; }
.stApp p, .stApp li { color: #cbd5e1; }
.stApp code, .stApp pre, .stApp pre * { font-family: 'JetBrains Mono', ui-monospace, monospace !important; }

/* ---------- Sidebar ---------- */
section[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #0b1224 0%, #090e1c 100%) !important;
  border-right: 1px solid var(--ps-border);
}
section[data-testid="stSidebar"] div[role="radiogroup"] { gap: 6px; }
section[data-testid="stSidebar"] div[role="radiogroup"] > label {
  padding: 10px 14px; border-radius: 12px;
  border: 1px solid transparent;
  transition: all .2s ease; cursor: pointer;
}
section[data-testid="stSidebar"] div[role="radiogroup"] > label:hover {
  background: rgba(34, 211, 238, 0.08);
  border-color: rgba(34, 211, 238, 0.25);
  transform: translateX(3px);
}
section[data-testid="stSidebar"] div[role="radiogroup"] > label:has(input:checked) {
  background: linear-gradient(90deg, rgba(34, 211, 238, 0.20), rgba(168, 85, 247, 0.20));
  border-color: rgba(34, 211, 238, 0.40);
  box-shadow: 0 0 22px rgba(34, 211, 238, 0.12);
}
.sidebar-brand { text-shadow: 0 0 24px rgba(34, 211, 238, 0.45); }
.health-online { animation: psPulse 2.4s ease-in-out infinite; border-radius: 10px; }

/* ---------- Metric cards ---------- */
div[data-testid="stMetric"] {
  background: var(--ps-card);
  -webkit-backdrop-filter: blur(14px); backdrop-filter: blur(14px);
  border: 1px solid var(--ps-border);
  border-radius: 18px; padding: 16px 20px;
  box-shadow: 0 10px 34px rgba(0, 0, 0, 0.38);
  transition: transform .22s ease, border-color .22s ease, box-shadow .22s ease;
}
div[data-testid="stMetric"]:hover {
  transform: translateY(-4px);
  border-color: rgba(34, 211, 238, 0.5);
  box-shadow: 0 14px 40px rgba(34, 211, 238, 0.16);
}
div[data-testid="stMetricLabel"] p { color: var(--ps-muted) !important; font-weight: 600; letter-spacing: .04em; text-transform: uppercase; font-size: .72rem !important; }
div[data-testid="stMetricValue"] { font-weight: 800 !important; color: #f1f5f9; }

/* ---------- Text area (prompt box) ---------- */
div[data-baseweb="textarea"] {
  background: rgba(10, 16, 32, 0.85) !important;
  border: 1px solid rgba(148, 163, 184, 0.22) !important;
  border-radius: 16px !important;
  transition: border-color .2s ease, box-shadow .2s ease;
}
div[data-baseweb="textarea"]:focus-within {
  border-color: var(--ps-cyan) !important;
  box-shadow: 0 0 0 3px rgba(34, 211, 238, 0.18), 0 0 36px rgba(34, 211, 238, 0.16);
}
.stTextArea textarea { background: transparent !important; color: var(--ps-text) !important; font-size: 1.02rem; line-height: 1.65; padding: 14px 16px; }
div[data-baseweb="input"], div[data-baseweb="select"] > div {
  background: rgba(10, 16, 32, 0.85) !important;
  border-radius: 12px !important;
  border: 1px solid rgba(148, 163, 184, 0.22) !important;
}

/* ---------- Buttons ---------- */
.stButton > button, .stDownloadButton > button {
  border-radius: 12px; font-weight: 600;
  border: 1px solid rgba(148, 163, 184, 0.24);
  background: rgba(15, 23, 42, 0.75); color: var(--ps-text);
  transition: transform .18s ease, border-color .18s ease, box-shadow .18s ease, filter .18s ease;
}
.stButton > button:hover, .stDownloadButton > button:hover {
  transform: translateY(-2px);
  border-color: var(--ps-cyan); color: #fff;
  box-shadow: 0 8px 26px rgba(34, 211, 238, 0.22);
}
.stButton > button:active { transform: translateY(0) scale(.98); }
.stButton > button[kind="primary"],
.stButton > button[data-testid="stBaseButton-primary"],
button[data-testid="baseButton-primary"] {
  background: linear-gradient(135deg, #06b6d4, #6366f1, #a855f7, #06b6d4) !important;
  background-size: 300% 100% !important;
  animation: psShift 6s ease infinite;
  border: none !important; color: #fff !important;
  box-shadow: 0 8px 28px rgba(99, 102, 241, 0.45);
}
.stButton > button[kind="primary"]:hover,
.stButton > button[data-testid="stBaseButton-primary"]:hover,
button[data-testid="baseButton-primary"]:hover {
  filter: brightness(1.12);
  box-shadow: 0 12px 36px rgba(139, 92, 246, 0.55);
}

/* ---------- Expanders, alerts, tables, code ---------- */
div[data-testid="stExpander"] {
  background: var(--ps-card);
  border: 1px solid var(--ps-border) !important;
  border-radius: 16px; overflow: hidden;
}
div[data-testid="stAlert"] {
  border-radius: 14px; border: 1px solid var(--ps-border);
  -webkit-backdrop-filter: blur(10px); backdrop-filter: blur(10px);
}
div[data-testid="stDataFrame"] {
  border: 1px solid var(--ps-border); border-radius: 16px; overflow: hidden;
  box-shadow: 0 8px 28px rgba(0, 0, 0, 0.3);
}
.stApp pre {
  background: #0a1020 !important;
  border: 1px solid rgba(34, 211, 238, 0.26) !important;
  border-radius: 14px !important;
}
div[data-testid="stPlotlyChart"] {
  background: var(--ps-card);
  border: 1px solid var(--ps-border); border-radius: 18px; padding: 10px;
  box-shadow: 0 10px 34px rgba(0, 0, 0, 0.32);
}
.js-plotly-plot .plotly .main-svg { background: transparent !important; }

/* ---------- Progress bar + tabs ---------- */
.stProgress > div > div > div > div {
  background-image: linear-gradient(90deg, #22d3ee, #818cf8, #c084fc) !important;
  border-radius: 999px;
}
.stTabs [data-baseweb="tab-list"] { gap: 6px; }
.stTabs [data-baseweb="tab"] { border-radius: 10px; padding: 8px 16px; }
.stTabs [aria-selected="true"] { background: rgba(34, 211, 238, 0.12); }

/* ================= V2 COMPONENTS ================= */

/* ---------- Hero ---------- */
.ps-hero {
  position: relative; overflow: hidden;
  padding: 30px 34px; margin-bottom: 18px; border-radius: 22px;
  background: linear-gradient(135deg, rgba(34,211,238,.10), rgba(139,92,246,.14) 60%, rgba(236,72,153,.10));
  border: 1px solid rgba(148, 163, 184, 0.20);
  box-shadow: 0 20px 60px rgba(0, 0, 0, 0.40);
}
.ps-hero::before {
  content: ""; position: absolute; inset: -60%;
  background: conic-gradient(from 0deg, transparent 0deg, rgba(34,211,238,.20) 40deg, transparent 90deg);
  animation: psSpin 10s linear infinite;
}
.ps-hero > * { position: relative; z-index: 1; }
.ps-live {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 5px 12px; border-radius: 999px; font-size: .72rem; font-weight: 700; letter-spacing: .08em;
  color: #67e8f9; background: rgba(34,211,238,.10); border: 1px solid rgba(34,211,238,.35);
}
.ps-dot { width: 8px; height: 8px; border-radius: 50%; background: #22d3ee; animation: psPulse 1.8s ease-in-out infinite; }
.ps-title {
  margin: 12px 0 6px 0; font-size: 2.7rem; font-weight: 800; letter-spacing: -0.03em; line-height: 1.05; color: #f8fafc;
}
.ps-title span {
  background: linear-gradient(90deg, #22d3ee, #818cf8, #e879f9);
  -webkit-background-clip: text; background-clip: text; -webkit-text-fill-color: transparent;
}
.ps-tag { margin: 0 0 14px 0; color: #cbd5e1; font-size: 1.02rem; max-width: 760px; }
.ps-tags { display: flex; flex-wrap: wrap; gap: 8px; }
.ps-tags i {
  font-style: normal; font-size: .76rem; font-weight: 600; padding: 5px 12px; border-radius: 999px;
  color: #e2e8f0; background: rgba(15,23,42,.65); border: 1px solid rgba(148,163,184,.25);
}

/* ---------- Decision banner ---------- */
.ps-banner {
  display: flex; align-items: center; gap: 16px;
  padding: 16px 22px; margin: 6px 0 14px 0; border-radius: 18px;
  border: 1px solid var(--c); background: linear-gradient(90deg, var(--bg), rgba(15,23,42,.55));
  box-shadow: 0 0 34px var(--glow);
  animation: psFadeUp .5s ease both;
}
.ps-banner .ic { font-size: 2rem; line-height: 1; }
.ps-banner .tt { font-size: 1.25rem; font-weight: 800; color: var(--c); letter-spacing: .01em; }
.ps-banner .ds { color: #cbd5e1; font-size: .92rem; margin-top: 2px; }
.ps-banner.allow  { --c:#34d399; --bg:rgba(52,211,153,.14);  --glow:rgba(52,211,153,.18); }
.ps-banner.warn   { --c:#fbbf24; --bg:rgba(251,191,36,.14);  --glow:rgba(251,191,36,.18); }
.ps-banner.redact { --c:#a78bfa; --bg:rgba(167,139,250,.16); --glow:rgba(167,139,250,.22); }
.ps-banner.block  { --c:#f87171; --bg:rgba(248,113,113,.16); --glow:rgba(248,113,113,.28); animation: psFadeUp .5s ease both, psAlarm 2s ease-in-out infinite .5s; }

/* ---------- Pipeline ---------- */
.ps-pipe { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin: 4px 0 14px 0; }
.ps-step {
  display: flex; flex-direction: column; align-items: center; gap: 4px;
  min-width: 88px; padding: 10px 14px; border-radius: 14px;
  background: rgba(15,23,42,.7); border: 1px solid rgba(148,163,184,.18);
  opacity: .35;
  animation: psStepOn .5s ease forwards; animation-delay: calc(var(--i) * .35s);
}
.ps-step span { font-size: 1.3rem; }
.ps-step b { font-size: .72rem; letter-spacing: .04em; color: #cbd5e1; font-weight: 600; text-align: center; }
.ps-arrow { width: 20px; height: 2px; border-radius: 2px; background: linear-gradient(90deg, #22d3ee, #8b5cf6); opacity: .55; }
.ps-step.ps-blocked { animation-name: psStepBlock; }
@keyframes psStepOn { to { opacity: 1; border-color: rgba(34,211,238,.55); box-shadow: 0 0 22px rgba(34,211,238,.18); } }
@keyframes psStepBlock { to { opacity: 1; border-color: rgba(248,113,113,.7); box-shadow: 0 0 24px rgba(248,113,113,.30); } }

/* ---------- Entity chips ---------- */
.ps-chips { display: flex; flex-wrap: wrap; gap: 8px; }
.ps-chip {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 6px 12px; border-radius: 999px; font-size: .78rem; font-weight: 700; letter-spacing: .03em;
  color: var(--c); background: rgba(15,23,42,.7); border: 1px solid var(--c);
  transition: transform .18s ease, box-shadow .18s ease;
}
.ps-chip:hover { transform: translateY(-2px); box-shadow: 0 6px 20px var(--c); }
.ps-chip em { font-style: normal; color: #0b1020; background: var(--c); border-radius: 999px; padding: 1px 8px; font-size: .72rem; }
.ps-clean { color: #34d399; font-weight: 600; }
.ps-sub { color: #94a3b8; font-size: .72rem; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; margin: 2px 0 8px 0; }

/* ---------- Motion + scrollbar ---------- */
@keyframes psFadeUp { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: none; } }
@keyframes psSpin { to { transform: rotate(360deg); } }
@keyframes psShift { 0% { background-position: 0% 50%; } 50% { background-position: 100% 50%; } 100% { background-position: 0% 50%; } }
@keyframes psPulse { 0%,100% { box-shadow: 0 0 0 0 rgba(34,211,238,.55); } 50% { box-shadow: 0 0 0 8px rgba(34,211,238,0); } }
@keyframes psAlarm { 0%,100% { box-shadow: 0 0 22px rgba(248,113,113,.22); } 50% { box-shadow: 0 0 46px rgba(248,113,113,.50); } }
.element-container { animation: psFadeUp .45s ease both; }
::-webkit-scrollbar { width: 10px; height: 10px; }
::-webkit-scrollbar-track { background: #0a1020; }
::-webkit-scrollbar-thumb { background: linear-gradient(180deg, #22d3ee, #8b5cf6); border-radius: 8px; }

@media (prefers-reduced-motion: reduce) {
  .ps-hero::before, .stApp::before, .ps-dot, .health-online, .ps-banner.block,
  .stButton > button[kind="primary"] { animation: none !important; }
  .ps-step { animation-duration: .01s; animation-delay: 0s; }
}
</style>
"""

TYPE_COLORS: Dict[str, str] = {
    "API_KEY": "#f87171", "JWT": "#f87171", "PASSWORD": "#fb7185",
    "CREDIT_CARD": "#fb923c", "AADHAAR": "#fbbf24", "PAN": "#facc15",
    "EMAIL": "#38bdf8", "PHONE": "#22d3ee", "IP_ADDRESS": "#2dd4bf",
    "DB_CONNECTION": "#f472b6", "CONFIDENTIAL_DOCUMENT": "#c084fc",
    "PERSON": "#818cf8", "ORG": "#a78bfa", "GPE": "#34d399",
}
_DEFAULT_COLOR = "#94a3b8"

_DECISIONS = {
    "ALLOW": ("✅", "ALLOWED: safe to send", "No sensitive data found. This prompt can go to the LLM as it is.", "allow"),
    "WARN": ("⚠️", "WARNING: proceed with caution", "Low-risk items were found. Review the prompt before sending.", "warn"),
    "REDACT": ("✦", "REDACTED: safe to send", "Sensitive data was replaced with placeholders before it could reach the LLM.", "redact"),
    "BLOCK": ("⛔", "BLOCKED: nothing was sent", "Critical secrets were found, so the prompt was stopped before reaching the LLM.", "block"),
}

_HERO_HTML = (
    '<div class="ps-hero">'
    '<span class="ps-live"><span class="ps-dot"></span>LIVE · REAL-TIME PROTECTION</span>'
    '<div class="ps-title">Prompt<span>Shield</span></div>'
    '<p class="ps-tag">Detect, redact and block confidential data before it ever reaches an AI model.</p>'
    '<div class="ps-tags"><i>Regex</i><i>spaCy NER</i><i>Python AST</i><i>Risk Engine</i><i>Zero-prompt storage</i></div>'
    '</div>'
)


def inject() -> None:
    """Inject the premium theme CSS into the current Streamlit page."""
    st.markdown(_CSS, unsafe_allow_html=True)


def hero() -> None:
    """Animated hero banner."""
    st.markdown(_HERO_HTML, unsafe_allow_html=True)


def _banner_html(decision: str) -> str:
    icon, title, desc, cls = _DECISIONS.get(decision, _DECISIONS["WARN"])
    return (
        f'<div class="ps-banner {cls}"><div class="ic">{icon}</div>'
        f'<div><div class="tt">{html.escape(title)}</div><div class="ds">{html.escape(desc)}</div></div></div>'
    )


def _pipeline_html(decision: str) -> str:
    blocked = decision == "BLOCK"
    steps = [
        ("⌨️", "Input", False),
        ("🔎", "Detect", False),
        ("✂️", "Redact", False),
        ("🛡️", "Safe prompt", False),
        ("🚫" if blocked else "🤖", "Blocked" if blocked else "LLM", blocked),
    ]
    parts: List[str] = ['<div class="ps-sub">Protection pipeline</div><div class="ps-pipe">']
    for i, (icon, label, is_block) in enumerate(steps):
        cls = "ps-step ps-blocked" if is_block else "ps-step"
        parts.append(f'<div class="{cls}" style="--i:{i}"><span>{icon}</span><b>{html.escape(label)}</b></div>')
        if i < len(steps) - 1:
            parts.append('<div class="ps-arrow"></div>')
    parts.append("</div>")
    return "".join(parts)


def _chips_html(detections: List[Dict[str, Any]]) -> str:
    if not detections:
        return '<div class="ps-sub">Entities found</div><div class="ps-clean">✔ No sensitive entities found</div>'
    counts = Counter(str(d.get("type", "UNKNOWN")) for d in detections)
    chips = []
    for etype, n in counts.most_common():
        color = TYPE_COLORS.get(etype, _DEFAULT_COLOR)
        chips.append(f'<span class="ps-chip" style="--c:{color}">{html.escape(etype)}<em>{n}</em></span>')
    return '<div class="ps-sub">Entities found</div><div class="ps-chips">' + "".join(chips) + "</div>"


def _gauge(score: float) -> go.Figure:
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=float(score),
            number={"suffix": " / 100", "font": {"size": 34, "color": "#f1f5f9"}},
            title={"text": "RISK SCORE", "font": {"size": 13, "color": "#94a3b8"}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": "#475569", "tickfont": {"color": "#94a3b8"}},
                "bar": {"color": "#22d3ee", "thickness": 0.28},
                "bgcolor": "rgba(0,0,0,0)",
                "borderwidth": 0,
                "steps": [
                    {"range": [0, 34], "color": "rgba(52,211,153,0.35)"},
                    {"range": [34, 69], "color": "rgba(251,191,36,0.35)"},
                    {"range": [69, 100], "color": "rgba(248,113,113,0.40)"},
                ],
                "threshold": {"line": {"color": "#f8fafc", "width": 3}, "thickness": 0.8, "value": float(score)},
            },
        )
    )
    fig.update_layout(
        height=250,
        margin=dict(l=24, r=24, t=50, b=10),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"family": "Inter, sans-serif", "color": "#e2e8f0"},
    )
    return fig


def insight_row(risk_score: float, risk_level: str, decision: str, detections: List[Dict[str, Any]]) -> None:
    """Decision banner, risk gauge, animated pipeline and entity chips."""
    decision = str(decision).upper()
    st.markdown(_banner_html(decision), unsafe_allow_html=True)
    col_gauge, col_info = st.columns([1, 1.7])
    with col_gauge:
        st.plotly_chart(_gauge(risk_score), use_container_width=True, config={"displayModeBar": False})
    with col_info:
        st.markdown(_pipeline_html(decision), unsafe_allow_html=True)
        st.markdown(_chips_html(detections), unsafe_allow_html=True)


def on_result(result: Dict[str, Any]) -> None:
    """Pop-up toast when an analysis finishes."""
    decision = str(result.get("decision", "")).upper()
    n = len(result.get("detections", []) or [])
    icon, title, _, _ = _DECISIONS.get(decision, _DECISIONS["WARN"])
    try:
        st.toast(f"{title} · {n} entit{'y' if n == 1 else 'ies'} found", icon=icon)
    except Exception:
        pass
