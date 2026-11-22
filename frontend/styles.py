"""
PromptShield Frontend Styles & UI Components
Contains all CSS, theme declarations, color-coded badges, and text masking utilities.
Themes: Dark background (#0a0f1e), Cyan/Purple accents (#38bdf8, #818cf8), Inter font.
All CSS lives in this file per PROJECT_SPEC.md rules.
"""

from typing import List, Dict, Any
import html

# ── Cybersecurity Theme CSS ───────────────────────────────────────────────────
CYBER_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

/* Global styling */
html, body, [class*="css"], .stApp {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif !important;
    background-color: #080d1a !important;
    color: #e2e8f0;
}

/* Gradient Hero Header */
.shield-header {
    font-size: 2.2rem;
    font-weight: 800;
    background: linear-gradient(135deg, #00f2fe 0%, #4facfe 40%, #c084fc 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    background-clip: text;
    margin-bottom: 0.25rem;
    letter-spacing: -0.6px;
}
.shield-subtext {
    color: #94a3b8;
    font-size: 0.95rem;
    margin-bottom: 1.4rem;
    font-weight: 400;
}

/* Rounded Cards with Soft Glow and Hover */
.shield-card {
    background: linear-gradient(180deg, #0f172a 0%, #0d1527 100%);
    border: 1px solid #1e293b;
    border-radius: 12px;
    padding: 18px 20px;
    margin-bottom: 16px;
    box-shadow: 0 4px 20px -2px rgba(0, 0, 0, 0.4);
    transition: transform 0.2s ease, box-shadow 0.2s ease, border-color 0.2s ease;
}
.shield-card:hover {
    border-color: #38bdf8;
    box-shadow: 0 6px 24px -2px rgba(56, 189, 248, 0.12);
    transform: translateY(-2px);
}

.card-title {
    font-size: 1.05rem;
    font-weight: 700;
    color: #f1f5f9;
    margin-bottom: 10px;
    display: flex;
    align-items: center;
    gap: 8px;
}

/* Risk Level Pills */
.pill-low {
    background: rgba(16, 185, 129, 0.15);
    color: #34d399;
    border: 1px solid #059669;
    padding: 4px 14px;
    border-radius: 9999px;
    font-size: 0.85rem;
    font-weight: 700;
    display: inline-block;
}
.pill-medium {
    background: rgba(245, 158, 11, 0.15);
    color: #fbbf24;
    border: 1px solid #d97706;
    padding: 4px 14px;
    border-radius: 9999px;
    font-size: 0.85rem;
    font-weight: 700;
    display: inline-block;
}
.pill-high {
    background: rgba(239, 68, 68, 0.15);
    color: #f87171;
    border: 1px solid #dc2626;
    padding: 4px 14px;
    border-radius: 9999px;
    font-size: 0.85rem;
    font-weight: 700;
    display: inline-block;
}

/* Decision Badges */
.badge-allow {
    background: rgba(16, 185, 129, 0.2);
    color: #10b981;
    border: 1px solid #10b981;
    padding: 4px 12px;
    border-radius: 8px;
    font-weight: 700;
    font-size: 0.9rem;
    display: inline-flex;
    align-items: center;
    gap: 6px;
}
.badge-warn {
    background: rgba(245, 158, 11, 0.2);
    color: #f59e0b;
    border: 1px solid #f59e0b;
    padding: 4px 12px;
    border-radius: 8px;
    font-weight: 700;
    font-size: 0.9rem;
    display: inline-flex;
    align-items: center;
    gap: 6px;
}
.badge-redact {
    background: rgba(129, 140, 248, 0.2);
    color: #a5b4fc;
    border: 1px solid #6366f1;
    padding: 4px 12px;
    border-radius: 8px;
    font-weight: 700;
    font-size: 0.9rem;
    display: inline-flex;
    align-items: center;
    gap: 6px;
}
.badge-block {
    background: rgba(239, 68, 68, 0.2);
    color: #f87171;
    border: 1px solid #ef4444;
    padding: 4px 12px;
    border-radius: 8px;
    font-weight: 700;
    font-size: 0.9rem;
    display: inline-flex;
    align-items: center;
    gap: 6px;
}

/* Highlighted Entity Span in Prompt Viewer */
.highlight-entity {
    background: rgba(239, 68, 68, 0.2);
    color: #fca5a5;
    border-bottom: 2px solid #ef4444;
    border-radius: 4px;
    padding: 1px 4px;
    font-weight: 600;
}
.highlight-api {
    background: rgba(239, 68, 68, 0.25);
    color: #f87171;
    border-bottom: 2px solid #ef4444;
}
.highlight-pii {
    background: rgba(245, 158, 11, 0.25);
    color: #fcd34d;
    border-bottom: 2px solid #f59e0b;
}
.highlight-confidential {
    background: rgba(168, 85, 247, 0.25);
    color: #d8b4fe;
    border-bottom: 2px solid #a855f7;
}

/* Reason Alert Container */
.reason-box {
    background: rgba(15, 23, 42, 0.8);
    border-left: 4px solid #38bdf8;
    border-radius: 0 8px 8px 0;
    padding: 12px 16px;
    color: #cbd5e1;
    font-size: 0.9rem;
    margin: 12px 0;
}

/* Sidebar Branding & Health */
.sidebar-brand {
    text-align: center;
    padding: 12px 0 16px 0;
    border-bottom: 1px solid #1e293b;
    margin-bottom: 16px;
}
.health-online {
    background: rgba(6, 78, 59, 0.5);
    border: 1px solid #059669;
    color: #34d399;
    padding: 6px 12px;
    border-radius: 8px;
    font-size: 0.8rem;
    font-weight: 600;
    text-align: center;
    margin-top: 10px;
}
.health-offline {
    background: rgba(69, 10, 10, 0.5);
    border: 1px solid #dc2626;
    color: #f87171;
    padding: 6px 12px;
    border-radius: 8px;
    font-size: 0.8rem;
    font-weight: 600;
    text-align: center;
    margin-top: 10px;
}

/* Streamlit Widget Polishing */
.stTextArea textarea {
    background-color: #0b1329 !important;
    border: 1px solid #1e293b !important;
    border-radius: 10px !important;
    color: #f1f5f9 !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.9rem !important;
}
.stTextArea textarea:focus {
    border-color: #38bdf8 !important;
    box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.2) !important;
}

.stButton > button {
    border-radius: 8px !important;
    font-weight: 600 !important;
    font-size: 0.85rem !important;
    transition: all 0.2s ease !important;
}
.stButton > button:hover {
    transform: translateY(-1px);
    box-shadow: 0 4px 14px rgba(56, 189, 248, 0.25) !important;
}

/* Dataframe Styling */
[data-testid="stDataFrame"] {
    border-radius: 10px;
    overflow: hidden;
    border: 1px solid #1e293b;
}

hr {
    border-color: #1e293b !important;
}
</style>
"""


def render_risk_pill(risk_level: str) -> str:
    """Returns HTML for color-coded risk level pill."""
    lvl = (risk_level or "LOW").upper()
    if lvl == "LOW":
        return '<span class="pill-low">● LOW RISK</span>'
    elif lvl == "MEDIUM":
        return '<span class="pill-medium">▲ MEDIUM RISK</span>'
    else:
        return '<span class="pill-high">✖ HIGH RISK</span>'


def render_decision_badge(decision: str) -> str:
    """Returns HTML for color-coded decision badge with icon."""
    dec = (decision or "ALLOW").upper()
    if dec == "ALLOW":
        return '<span class="badge-allow">✓ ALLOW</span>'
    elif dec == "WARN":
        return '<span class="badge-warn">⚠ WARN</span>'
    elif dec == "REDACT":
        return '<span class="badge-redact">✦ REDACT</span>'
    else:
        return '<span class="badge-block">✖ BLOCK</span>'


def mask_sensitive_value(val: str, entity_type: str = "") -> str:
    """
    Partially masks sensitive text for safe display in the UI expander table.
    Examples:
      - 'sk-proj-1234567890abcdef' -> 'sk-proj-***def'
      - 'ravi@company.com' -> 'r***@company.com'
      - 'ProductionPassword99' -> 'Pr***99'
      - '4532-1234-5678-9010' -> '4532-****-****-9010'
    """
    if not val:
        return ""
    val = val.strip()
    length = len(val)

    if "@" in val:
        # Email masking
        user, domain = val.split("@", 1)
        masked_user = user[0] + "***" if len(user) > 1 else "***"
        return f"{masked_user}@{domain}"
    elif "-" in val and length == 19:
        # Formatted card (e.g. 4532-1234-5678-9010)
        parts = val.split("-")
        if len(parts) == 4:
            return f"{parts[0]}-****-****-{parts[3]}"
    elif length <= 4:
        return "***"
    elif length <= 10:
        return f"{val[:2]}***{val[-1]}"
    else:
        return f"{val[:4]}***{val[-3:]}"


def build_highlighted_prompt_html(original_text: str, detections: List[Dict[str, Any]]) -> str:
    """
    Constructs an HTML representation of the original prompt with color-coded entity spans.
    """
    if not original_text:
        return '<i style="color:#64748b;">No text provided</i>'
    if not detections:
        return f'<div style="font-family:\'JetBrains Mono\', monospace; white-space:pre-wrap; line-height:1.6; color:#e2e8f0;">{html.escape(original_text)}</div>'

    # Sort detections by start offset ascending
    sorted_dets = sorted(detections, key=lambda d: d.get("start", 0))

    html_parts = []
    last_idx = 0

    for det in sorted_dets:
        start = det.get("start", 0)
        end = det.get("end", 0)
        matched_text = det.get("text", "")
        etype = det.get("type", "SENSITIVE")

        # Pick badge highlight class based on category
        if "API" in etype or "PASSWORD" in etype or "SECRET" in etype or "JWT" in etype:
            cls = "highlight-entity highlight-api"
        elif "CONFIDENTIAL" in etype:
            cls = "highlight-entity highlight-confidential"
        else:
            cls = "highlight-entity highlight-pii"

        # Append preceding clean text
        if start > last_idx:
            html_parts.append(html.escape(original_text[last_idx:start]))

        # Append highlighted span with entity type label tooltip
        escaped_match = html.escape(original_text[start:end] if (end <= len(original_text) and start >= 0) else matched_text)
        span_html = f'<span class="{cls}" title="{etype}">{escaped_match} <small style="font-size:0.7em; opacity:0.8;">[{etype}]</small></span>'
        html_parts.append(span_html)
        last_idx = max(last_idx, end)

    # Append any remaining text
    if last_idx < len(original_text):
        html_parts.append(html.escape(original_text[last_idx:]))

    full_html = "".join(html_parts)
    return f"""
    <div style="font-family:'JetBrains Mono', monospace; font-size:0.92rem; background:#0b1329; border:1px solid #1e293b; border-radius:8px; padding:14px; white-space:pre-wrap; line-height:1.7; color:#e2e8f0;">
        {full_html}
    </div>
    """
