"""
PromptShield – Real-Time AI Data Protection Dashboard
Streamlit web application for interactive prompt security inspection,
real-time sanitization, audit logging, and security telemetry.
"""

import sys
import os
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime

from frontend.styles import (
    CYBER_CSS,
    render_risk_pill,
    render_decision_badge,
    mask_sensitive_value,
    build_highlighted_prompt_html,
)
from frontend.api import ShieldAPIClient
from frontend.chat_page import page_chat
from frontend.eval_page import page_evaluation
from frontend import ui_boost
from frontend import ui_cold

# Page configuration
st.set_page_config(
    page_title="PromptShield | AI Data Protection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Inject cybersecurity CSS
st.markdown(CYBER_CSS, unsafe_allow_html=True)
ui_boost.inject()
ui_cold.inject()

# 5 Presets per specification
PRESET_PROMPTS = {
    "1. Email + Salary": "Summarize Ravi's salary report and email it to ravi@company.com",
    "2. API Key": "Deploy the cluster with OpenAI key sk-proj-9843hf9834hf9834hf9834hf8934hf",
    "3. Python Hardcoded Password": "```python\ndef connect():\n    password = 'SuperSecretProductionPassword2024!'\n    return password\n```",
    "4. Safe Prompt": "Explain the time and space complexity of merge sort and quick sort algorithms.",
    "5. Tricky Safe Prompt": "How do I validate an email with regex in Python? Commit hash is 4b825dc642cb6eb9a060e54bf8d69288fbee4904."
}

# Initialize session state keys
if "prompt_input" not in st.session_state:
    st.session_state["prompt_input"] = ""
if "last_result" not in st.session_state:
    st.session_state["last_result"] = None
if "restored_view" not in st.session_state:
    st.session_state["restored_view"] = None


def render_sidebar():
    """Renders the navigation sidebar and live backend health indicator."""
    st.sidebar.markdown(
        """
        <div class="sidebar-brand">
            <h2 style="color: #38bdf8; margin: 0; font-weight: 800; font-size: 1.5rem;">🛡️ PromptShield</h2>
            <p style="color: #94a3b8; font-size: 0.8rem; margin: 4px 0 0 0;">Real-Time AI Data Firewall</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    page = st.sidebar.radio(
        "Navigation",
        ["🏠 Home", "🔍 Analyzer", "💬 Secure Chat", "📊 Dashboard", "🧪 Evaluation", "📜 Audit History", "ℹ️ About"],
        key="nav_page",
    )

    st.sidebar.markdown("---")

    # Backend Health Check indicator
    is_online = ShieldAPIClient.is_backend_online()
    if is_online:
        st.sidebar.markdown(
            '<div class="health-online">● Backend Engine: Online (8000)</div>',
            unsafe_allow_html=True,
        )
    else:
        st.sidebar.markdown(
            '<div class="health-offline">● Backend Engine: Offline (In-Process Fallback)</div>',
            unsafe_allow_html=True,
        )

    st.sidebar.markdown(
        """
        <div style="font-size: 0.75rem; color: #64748b; margin-top: 25px; line-height: 1.5;">
            <b>PromptShield Core</b><br>
            • Regex Pattern Matching<br>
            • spaCy NER & Context Rules<br>
            • Python AST Code Security<br>
            • Zero-Prompt DB Storage
        </div>
        """,
        unsafe_allow_html=True,
    )
    return page


# =============================================================================
# PAGE 1: PROMPT ANALYZER
# =============================================================================
def page_analyzer():
    ui_boost.hero()
    st.markdown(
        '<div class="shield-subtext">Real-time inspection, confidential data redaction, and policy enforcement before prompts reach external LLMs.</div>',
        unsafe_allow_html=True,
    )

    # ── Example Buttons Row (Spec Requirement) ────────────────────────────────
    st.markdown("<small style='color:#94a3b8; font-weight:600;'>TRY DEMO SCENARIOS:</small>", unsafe_allow_html=True)
    b1, b2, b3, b4, b5 = st.columns(5)

    with b1:
        if st.button("📧 Email + Salary", use_container_width=True):
            st.session_state["prompt_input"] = PRESET_PROMPTS["1. Email + Salary"]
            st.session_state["last_result"] = None
            st.session_state["restored_view"] = None
            st.rerun()
    with b2:
        if st.button("🔑 API Key Leak", use_container_width=True):
            st.session_state["prompt_input"] = PRESET_PROMPTS["2. API Key"]
            st.session_state["last_result"] = None
            st.session_state["restored_view"] = None
            st.rerun()
    with b3:
        if st.button("🐍 Python Code Secret", use_container_width=True):
            st.session_state["prompt_input"] = PRESET_PROMPTS["3. Python Hardcoded Password"]
            st.session_state["last_result"] = None
            st.session_state["restored_view"] = None
            st.rerun()
    with b4:
        if st.button("🛡️ Safe Prompt", use_container_width=True):
            st.session_state["prompt_input"] = PRESET_PROMPTS["4. Safe Prompt"]
            st.session_state["last_result"] = None
            st.session_state["restored_view"] = None
            st.rerun()
    with b5:
        if st.button("🎯 Tricky Safe Prompt", use_container_width=True):
            st.session_state["prompt_input"] = PRESET_PROMPTS["5. Tricky Safe Prompt"]
            st.session_state["last_result"] = None
            st.session_state["restored_view"] = None
            st.rerun()

    # ── Prompt Text Area ──────────────────────────────────────────────────────
    prompt_text = st.text_area(
        "Prompt Input",
        value=st.session_state.get("prompt_input", ""),
        height=140,
        placeholder="Type or paste a prompt here (e.g., 'Summarize Ravi\\'s salary report and email it to ravi@company.com')...",
        label_visibility="collapsed",
    )
    # Sync with session state
    st.session_state["prompt_input"] = prompt_text

    col_btn_run, col_btn_clear, _ = st.columns([1.5, 1.2, 5])
    with col_btn_run:
        analyze_clicked = st.button("🛡️ Shield & Analyze", type="primary", use_container_width=True)
    with col_btn_clear:
        if st.button("🔄 Clear", use_container_width=True):
            st.session_state["prompt_input"] = ""
            st.session_state["last_result"] = None
            st.session_state["restored_view"] = None
            st.rerun()

    # Execute inspection
    if analyze_clicked:
        if not prompt_text.strip():
            st.warning("Please enter a prompt to analyze.")
        else:
            with st.spinner("Scanning prompt through multi-layer detection pipeline..."):
                result = ShieldAPIClient.analyze_prompt(prompt_text)
                if "error" in result and not result.get("detections"):
                    st.error(result["error"])
                else:
                    st.session_state["last_result"] = result
                    ui_boost.on_result(result)
                    st.session_state["restored_view"] = None

    # ── Display Results ───────────────────────────────────────────────────────
    if st.session_state.get("last_result"):
        res = st.session_state["last_result"]
        detections = res.get("detections", [])
        risk_score = float(res.get("risk_score", 0.0))
        risk_level = res.get("risk_level", "LOW")
        decision = res.get("decision", "ALLOW")
        reason = res.get("reason", "No threats detected.")
        safe_prompt = res.get("safe_prompt", prompt_text)
        latency_ms = res.get("processing_time_ms", 0.0)

        st.markdown("---")

        # ── KPI Metrics Row (Metric Cards) ────────────────────────────────────
        m1, m2, m3, m4, m5 = st.columns(5)
        with m1:
            st.metric("Risk Score", f"{int(risk_score)} / 100")
            # Progress bar normalized to 0.0 - 1.0
            st.progress(min(max(risk_score / 100.0, 0.0), 1.0))
        with m2:
            st.markdown(f"**Risk Level:**<br>{render_risk_pill(risk_level)}", unsafe_allow_html=True)
        with m3:
            st.markdown(f"**Policy Decision:**<br>{render_decision_badge(decision)}", unsafe_allow_html=True)
        with m4:
            st.metric("Entities Found", len(detections))
        with m5:
            st.metric("Inspection Time", f"{latency_ms} ms")

        ui_boost.insight_row(risk_score, risk_level, decision, detections)

        # ── Policy Reason Container ───────────────────────────────────────────
        st.markdown(
            f"""
            <div class="reason-box">
                <b>Policy Action Rationale:</b> {reason}
            </div>
            """,
            unsafe_allow_html=True,
        )

        # ── Side-by-Side Cards (Original with Highlights vs Protected Prompt) ─
        st.markdown("### Prompt Inspection & Sanitization View")
        col_orig, col_safe = st.columns(2)

        with col_orig:
            st.markdown(
                """
                <div class="card-title">
                    🔍 <span>Original Prompt (Entity Highlights)</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
            highlighted_html = build_highlighted_prompt_html(prompt_text, detections)
            st.markdown(highlighted_html, unsafe_allow_html=True)

        with col_safe:
            st.markdown(
                """
                <div class="card-title">
                    🛡️ <span>Protected Prompt (Safe for External LLM)</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
            # st.code provides an automatic copy button!
            st.code(safe_prompt, language="text")

        # ── Entity Table in Expander with Partially Masked Values ─────────────
        with st.expander(f"📋 Detected Entities Breakdown ({len(detections)} items)", expanded=(len(detections) > 0)):
            if not detections:
                st.info("Clean prompt: Zero sensitive entities or credentials found.")
            else:
                table_rows = []
                for idx, d in enumerate(detections, 1):
                    raw_val = d.get("text", "")
                    etype = d.get("type", "UNKNOWN")
                    table_rows.append({
                        "#": idx,
                        "Entity Type": etype,
                        "Partially Masked Value": mask_sensitive_value(raw_val, etype),
                        "Span [Start:End]": f"[{d.get('start', 0)} : {d.get('end', 0)}]",
                        "Detector Engine": d.get("source", "detector").upper(),
                        "Confidence Score": f"{int(d.get('confidence', 0.9) * 100)}%" if d.get('confidence', 0) <= 1.0 else f"{int(d.get('confidence', 90))}%"
                    })
                df_entities = pd.DataFrame(table_rows)
                st.dataframe(df_entities, use_container_width=True, hide_index=True)

        # ── Local De-Anonymization / Restoration Demo ──────────────────────────
        mapping_id = res.get("mapping_id")
        if mapping_id:
            with st.expander("🔓 Test Local De-Anonymization (Restore Placeholders)"):
                st.caption(
                    "The local placeholder mapping lives strictly on your client machine. "
                    "External LLMs only ever see the protected prompt above."
                )
                if st.button("Restore Protected Prompt Locally"):
                    restored = ShieldAPIClient.restore_prompt(safe_prompt, mapping_id)
                    st.session_state["restored_view"] = restored

                if st.session_state.get("restored_view"):
                    st.success("Locally Restored Prompt:")
                    st.code(st.session_state["restored_view"], language="text")


# =============================================================================
# PAGE 2: DASHBOARD (PLOTLY DARK CHARTS)
# =============================================================================
def page_dashboard():
    st.markdown('<div class="shield-header">Security Telemetry Dashboard</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="shield-subtext">Aggregated cybersecurity metrics, threat distributions, and defense latency analytics.</div>',
        unsafe_allow_html=True,
    )

    stats = ShieldAPIClient.fetch_stats()
    history = ShieldAPIClient.fetch_history(limit=200)
    total_prompts = stats.get("total_prompts", 0)

    # Empty State
    if total_prompts == 0 and not history:
        st.markdown(
            """
            <div class="shield-card" style="text-align: center; padding: 40px 20px;">
                <h3 style="color: #94a3b8;">No Telemetry Records Yet</h3>
                <p style="color: #64748b;">Analyze prompts in the Analyzer to populate real-time threat intelligence charts.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    # Top KPI Metrics Cards
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.metric("Total Prompts Inspected", total_prompts)
    with c2:
        high_risk_count = stats.get("risk_counts", {}).get("HIGH", 0)
        pct = round(high_risk_count / total_prompts * 100, 1) if total_prompts > 0 else 0
        st.metric("High-Risk Violations", high_risk_count, f"{pct}% of total")
    with c3:
        avg_score = stats.get("avg_risk_score", 0.0)
        st.metric("Mean Threat Score", f"{avg_score} / 100")
    with c4:
        avg_time = stats.get("avg_processing_time_ms", 0.0)
        st.metric("Mean Inspection Latency", f"{avg_time} ms")

    st.markdown("---")

    # ── Plotly Charts Row 1: Decision Donut & Entity Bar Chart ────────────────
    col_chart1, col_chart2 = st.columns(2)

    with col_chart1:
        st.markdown("#### 🍩 Policy Decision Distribution")
        decision_counts = stats.get("decision_counts", {})
        if not decision_counts:
            decision_counts = {"ALLOW": 1}

        colors_map = {
            "ALLOW": "#10b981",
            "WARN": "#f59e0b",
            "REDACT": "#818cf8",
            "BLOCK": "#ef4444"
        }
        fig_donut = px.pie(
            names=list(decision_counts.keys()),
            values=list(decision_counts.values()),
            hole=0.55,
            color=list(decision_counts.keys()),
            color_discrete_map=colors_map,
        )
        fig_donut.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#cbd5e1", family="Inter"),
            margin=dict(t=20, b=20, l=20, r=20),
            legend=dict(orientation="h", yanchor="bottom", y=-0.1, xanchor="center", x=0.5),
        )
        st.plotly_chart(fig_donut, use_container_width=True)

    with col_chart2:
        st.markdown("#### 📊 Intercepted Entity Breakdown")
        # Compute entity counts from history
        entity_freq: Dict[str, int] = {}
        for h in history:
            ec = h.get("entity_counts", {})
            for k, v in ec.items():
                entity_freq[k] = entity_freq.get(k, 0) + int(v)

        if not entity_freq:
            entity_freq = {"Clean Prompts": 1}

        df_ent = pd.DataFrame(
            [{"Entity": k, "Count": v} for k, v in entity_freq.items()]
        ).sort_values("Count", ascending=True)

        fig_bar = px.bar(
            df_ent,
            x="Count",
            y="Entity",
            orientation="h",
            color="Count",
            color_continuous_scale=["#38bdf8", "#818cf8", "#c084fc"],
        )
        fig_bar.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#cbd5e1", family="Inter"),
            margin=dict(t=20, b=20, l=20, r=20),
            coloraxis_showscale=False,
            xaxis=dict(gridcolor="#1e293b"),
            yaxis=dict(gridcolor="#1e293b"),
        )
        st.plotly_chart(fig_bar, use_container_width=True)

    # ── Plotly Charts Row 2: Risk Over Time ───────────────────────────────────
    st.markdown("#### 📈 Threat Risk Score Over Time")
    if history:
        time_data = []
        for h in reversed(history):
            time_data.append({
                "Timestamp": h.get("timestamp", datetime.now().strftime("%H:%M:%S")),
                "Risk Score": float(h.get("risk_score", 0.0)),
                "Decision": h.get("decision", "ALLOW"),
            })
        df_time = pd.DataFrame(time_data)

        fig_line = px.scatter(
            df_time,
            x="Timestamp",
            y="Risk Score",
            color="Decision",
            color_discrete_map={
                "ALLOW": "#10b981",
                "WARN": "#f59e0b",
                "REDACT": "#818cf8",
                "BLOCK": "#ef4444"
            },
            size=[10] * len(df_time),
        )
        fig_line.add_trace(
            go.Scatter(
                x=df_time["Timestamp"],
                y=df_time["Risk Score"],
                mode="lines",
                line=dict(color="rgba(56, 189, 248, 0.4)", width=2),
                showlegend=False,
            )
        )
        fig_line.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#cbd5e1", family="Inter"),
            margin=dict(t=20, b=20, l=20, r=20),
            xaxis=dict(gridcolor="#1e293b"),
            yaxis=dict(gridcolor="#1e293b", range=[0, 105]),
        )
        st.plotly_chart(fig_line, use_container_width=True)


# =============================================================================
# PAGE 3: AUDIT HISTORY
# =============================================================================
def page_history():
    st.markdown('<div class="shield-header">Security Audit History</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="shield-subtext">Persistent SQLite audit trail storing metadata only (Hard Rule 1: Zero raw prompts stored).</div>',
        unsafe_allow_html=True,
    )

    history = ShieldAPIClient.fetch_history(limit=100)

    # Filter controls
    col_f1, col_f2, col_clear = st.columns([2, 2, 1])
    with col_f1:
        f_decision = st.selectbox("Filter by Decision:", ["ALL", "ALLOW", "WARN", "REDACT", "BLOCK"])
    with col_f2:
        f_risk = st.selectbox("Filter by Risk Tier:", ["ALL", "LOW", "MEDIUM", "HIGH"])
    with col_clear:
        st.markdown("<div style='height:28px;'></div>", unsafe_allow_html=True)
        if st.button("🗑️ Clear History", use_container_width=True):
            ShieldAPIClient.clear_history()
            st.success("Audit history reset.")
            st.rerun()

    # Empty State
    if not history:
        st.info("No audit logs recorded yet. Run inspections from the Analyzer to generate history.")
        return

    # Filter data
    filtered = history
    if f_decision != "ALL":
        filtered = [h for h in filtered if h.get("decision", "").upper() == f_decision]
    if f_risk != "ALL":
        filtered = [h for h in filtered if h.get("risk_level", "").upper() == f_risk]

    if not filtered:
        st.warning("No records match the selected filters.")
        return

    # Build styled dataframe
    rows = []
    for h in filtered:
        entity_counts = h.get("entity_counts", {})
        entity_summary = ", ".join(f"{k} ({v})" for k, v in entity_counts.items()) if entity_counts else "Clean"
        rows.append({
            "Log ID": h.get("id"),
            "Timestamp": h.get("timestamp"),
            "Risk Score": f"{int(h.get('risk_score', 0))}/100",
            "Risk Tier": h.get("risk_level"),
            "Decision": h.get("decision"),
            "Entities Intercepted": entity_summary,
            "Latency": f"{h.get('processing_time_ms', 0)} ms",
        })

    df_hist = pd.DataFrame(rows)
    st.dataframe(df_hist, use_container_width=True, hide_index=True)


# =============================================================================
# PAGE 4: ABOUT
# =============================================================================
def page_about():
    st.markdown('<div class="shield-header">About PromptShield</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="shield-subtext">Enterprise-grade real-time AI data loss prevention and prompt confidentiality firewall.</div>',
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        ### Multi-Layer Security Architecture
        PromptShield acts as an intelligent firewall between enterprise users and external AI/LLMs.
        It intercepts prompts, runs multi-layer detection with strict priority merging, redacts confidential data
        using meaning-preserving placeholders, and scores threat severity.

        ```
        +-------------------------------------------------------------+
        |                     Raw User Prompt                         |
        +-------------------------------------------------------------+
                                      |
                                      v
        +-------------------------------------------------------------+
        | Layer 1: Regex Engine                                       |
        | Emails, Phones, API Keys, Passwords, Credit Cards, Aadhaar  |
        +-------------------------------------------------------------+
                                      |
                                      v
        +-------------------------------------------------------------+
        | Layer 2: spaCy NER & Context Rules                          |
        | Person, Org, GPE, Lowercase Names, Confidential Keywords    |
        +-------------------------------------------------------------+
                                      |
                                      v
        +-------------------------------------------------------------+
        | Layer 3: Python AST Code Security                           |
        | Credentials in assignments & function calls, syntax guard   |
        +-------------------------------------------------------------+
                                      |
                                      v
        +-------------------------------------------------------------+
        | Priority Overlap Resolution & Policy Engine                 |
        | ALLOW | WARN | REDACT | BLOCK (API keys produce BLOCK)      |
        +-------------------------------------------------------------+
                                      |
                                      v
        +-------------------------------------------------------------+
        | Safe Prompt with Semantic Placeholders                      |
        | e.g. "Send [PERSON_1]'s [CONFIDENTIAL_DOC_1] to [EMAIL_1]"  |
        +-------------------------------------------------------------+
                                      |
                                      v
        | External LLM receives ONLY the Safe Prompt                  |
        | (Local placeholder mapping never leaves client memory)      |
        ```

        ### Key Security Guarantees
        1. **Zero Raw Prompt Storage (Hard Rule 1):** The database stores only metadata (timestamp, risk score, decision, entity counts).
        2. **Single-Use Ephemeral Mapping (Hard Rule 2):** Placeholder-to-original mappings exist in client memory for one request only.
        3. **Deterministic Overlap Priority (Hard Rule 3):** `API_KEY > PASSWORD > CREDIT_CARD > AADHAAR > PAN > EMAIL > PHONE > IP_ADDRESS > CONFIDENTIAL_DOCUMENT > PERSON > ORG > GPE`.
        4. **False Positive Guard (Hard Rule 4 & 5):** Git hashes, UUIDs, "Python", or "Monday" are never flagged as secrets or person names.
        """
    )


# =============================================================================
# MAIN APPLICATION ROUTER
# =============================================================================
def page_home():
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
        page_analyzer()
    elif selected_page == "💬 Secure Chat":
        page_chat()
    elif selected_page == "📊 Dashboard":
        page_dashboard()
    elif selected_page == "🧪 Evaluation":
        page_evaluation()
    elif selected_page == "📜 Audit History":
        page_history()
    elif selected_page == "ℹ️ About":
        page_about()


if __name__ == "__main__":
    main()
