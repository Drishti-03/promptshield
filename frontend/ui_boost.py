"""PromptShield UI boost: a drop-in premium theme layer for the Streamlit frontend.

Call ui_boost.inject() once (at the end of frontend/app.py). It only adds CSS,
so it never changes detection logic or app behaviour.
"""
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
  background: linear-gradient(90deg, #22d3ee, #8b5cf6, #ec4899);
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
.stButton > button:active { transform: translateY(0); }
.stButton > button[kind="primary"],
.stButton > button[data-testid="stBaseButton-primary"],
button[data-testid="baseButton-primary"] {
  background: linear-gradient(135deg, #06b6d4 0%, #6366f1 55%, #a855f7 100%) !important;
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

/* ---------- Motion + scrollbar ---------- */
@keyframes psFadeUp { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: none; } }
.element-container { animation: psFadeUp .45s ease both; }
::-webkit-scrollbar { width: 10px; height: 10px; }
::-webkit-scrollbar-track { background: #0a1020; }
::-webkit-scrollbar-thumb { background: linear-gradient(180deg, #22d3ee, #8b5cf6); border-radius: 8px; }
</style>
"""


def inject() -> None:
    """Inject the premium theme CSS into the current Streamlit page."""
    st.markdown(_CSS, unsafe_allow_html=True)
