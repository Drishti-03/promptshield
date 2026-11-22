"""
PromptShield Frontend UI Elements
Provides badge renderers and the CSS loader.
All CSS is defined in frontend/styles.py (spec rule).
"""

import streamlit as st
from frontend.styles import CYBER_CSS


def load_cyber_css():
    """Injects the PromptShield cybersecurity CSS theme from styles.py."""
    st.markdown(CYBER_CSS, unsafe_allow_html=True)


def render_risk_badge(risk_level: str) -> str:
    """Returns HTML for color-coded risk level badge."""
    level = risk_level.upper()
    if level == "LOW":
        return '<span class="badge-low">● LOW RISK</span>'
    elif level == "MEDIUM":
        return '<span class="badge-medium">▲ MEDIUM RISK</span>'
    else:
        return '<span class="badge-high">✖ HIGH RISK</span>'


def render_action_badge(action: str) -> str:
    """Returns HTML for color-coded policy action badge."""
    act = action.upper()
    if act == "ALLOW":
        return '<span class="action-allow">✓ ALLOW</span>'
    elif act == "WARN":
        return '<span class="action-warn">⚠ WARN</span>'
    elif act == "REDACT":
        return '<span class="action-redact">✦ REDACT</span>'
    else:
        return '<span class="action-block">✖ BLOCK</span>'
