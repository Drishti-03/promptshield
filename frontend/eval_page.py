"""Evaluation page: accuracy, precision, recall, F1, confusion matrix and error examples."""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / "reports" / "evaluation.json"


def _confusion_figure(c: dict) -> go.Figure:
    z = [[c["tn"], c["fp"]], [c["fn"], c["tp"]]]
    fig = go.Figure(
        go.Heatmap(
            z=z,
            x=["Predicted safe", "Predicted confidential"],
            y=["Actually safe", "Actually confidential"],
            colorscale=[[0, "#0f172a"], [1, "#22d3ee"]],
            showscale=False,
            hoverinfo="skip",
        )
    )
    for i, row in enumerate(z):
        for j, val in enumerate(row):
            fig.add_annotation(x=j, y=i, text=str(val), showarrow=False, font={"size": 30, "color": "#f8fafc"})
    fig.update_yaxes(autorange="reversed")
    fig.update_layout(
        height=330,
        margin=dict(l=10, r=10, t=10, b=10),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#e2e8f0"},
    )
    return fig


def _error_table(items: list) -> None:
    if not items:
        st.success("None, nice.")
        return
    df = pd.DataFrame(
        [
            {
                "Prompt": e["prompt"],
                "Decision": e["decision"],
                "Risk": e["risk_score"],
                "Entities found": ", ".join(e["entities"]) or "none",
            }
            for e in items
        ]
    )
    st.dataframe(df, use_container_width=True, hide_index=True)


def page_evaluation() -> None:
    st.markdown('<div class="shield-header">Evaluation</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="shield-subtext">How well does PromptShield tell confidential prompts from safe ones? '
        "Run it on a labelled CSV and see the numbers.</div>",
        unsafe_allow_html=True,
    )

    col_in, col_btn = st.columns([3, 1])
    with col_in:
        csv_path = st.text_input("Labelled test dataset (CSV with prompt and label columns)", value="data/sample_test_set.csv")
    with col_btn:
        st.write("")
        st.write("")
        run = st.button("▶ Run evaluation", type="primary", use_container_width=True)

    if run:
        try:
            from backend.evaluation import run_evaluation

            with st.spinner("Running the detection pipeline on every prompt..."):
                run_evaluation(csv_path)
        except Exception as exc:
            st.error(str(exc))

    if not REPORT.exists():
        st.info("No results yet. Click **Run evaluation** to generate them.")
        return

    data = json.loads(REPORT.read_text(encoding="utf-8"))
    m, c = data["metrics"], data["confusion"]
    st.caption(f"Dataset: {data['dataset']} · {data['total']} prompts · {data['generated_at']} · {data['rule']}")

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Accuracy", f"{m['accuracy']:.1%}")
    k2.metric("Precision", f"{m['precision']:.1%}")
    k3.metric("Recall", f"{m['recall']:.1%}")
    k4.metric("F1 score", f"{m['f1']:.1%}")

    left, right = st.columns([1, 1.2])
    with left:
        st.markdown("##### Confusion matrix")
        st.plotly_chart(_confusion_figure(c), use_container_width=True, config={"displayModeBar": False})
    with right:
        st.markdown("##### How to read this")
        st.markdown(
            f"- **{c['tp']}** confidential prompts were caught.\n"
            f"- **{c['tn']}** safe prompts were correctly allowed.\n"
            f"- **{c['fp']}** safe prompts were flagged by mistake (false alarms).\n"
            f"- **{c['fn']}** confidential prompts were missed (the risky ones)."
        )
        st.caption("Missed prompts are usually paraphrased secrets with no obvious keywords. That is where BERT and semantic search help.")

    with st.expander(f"False positives ({len(data['false_positives'])}): safe prompts that were flagged"):
        _error_table(data["false_positives"])
    with st.expander(f"False negatives ({len(data['false_negatives'])}): confidential prompts that were missed"):
        _error_table(data["false_negatives"])
