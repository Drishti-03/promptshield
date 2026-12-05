"""Secure Chat page: only the protected prompt ever reaches the AI model."""
from __future__ import annotations

import json
import os
import urllib.request
from pathlib import Path

import streamlit as st

try:
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parent.parent / ".env")
except Exception:
    pass

from frontend import ui_boost
from frontend.styles import render_decision_badge, render_risk_pill

EXAMPLES = {
    "📧 Email + salary": "Summarize Ravi's salary report and email it to ravi@company.com",
    "🔑 Leaked key": "Why does my call fail? My OpenAI key is sk-proj-abc123def456ghi789jkl012mno345",
    "🛡️ Normal question": "Explain how binary search works in simple words",
}


def _ask(prompt: str, restore: bool) -> dict:
    """Call the backend /chat endpoint; fall back to running the same logic in-process."""
    base = os.getenv("API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
    key = os.getenv("API_KEY", "")
    try:
        req = urllib.request.Request(
            f"{base}/chat",
            data=json.dumps({"prompt": prompt, "restore": restore}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-API-Key": key},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=120) as resp:  # nosec B310 (local backend URL)
            data = json.loads(resp.read().decode("utf-8"))
        data["_mode"] = "api"
        return data
    except Exception:
        from backend.chat import run_chat

        data = run_chat(prompt, restore)
        data["_mode"] = "in-process"
        return data


def _render_assistant(msg: dict) -> None:
    decision = str(msg.get("decision", "WARN"))
    with st.chat_message("assistant", avatar="🛡️"):
        st.markdown(
            f"{render_decision_badge(decision)} &nbsp; {render_risk_pill(str(msg.get('risk_level', 'LOW')))} &nbsp; "
            f"<span style='color:#94a3b8;font-size:.8rem'>risk {int(msg.get('risk_score', 0))}/100 · "
            f"{msg.get('processing_time_ms', 0)} ms</span>",
            unsafe_allow_html=True,
        )
        st.markdown(msg.get("answer", ""))
        if msg.get("notice"):
            st.caption(msg["notice"])
        with st.expander("🔒 What the AI model actually saw"):
            if msg.get("llm_called"):
                st.code(msg.get("safe_prompt", ""), language="text")
            else:
                st.write("Nothing. The message was blocked before it reached the model.")
            st.caption(msg.get("reason", ""))
            counts = msg.get("entity_counts") or {}
            chips = getattr(ui_boost, "_chips_html", None)
            if chips:
                dets = [{"type": t} for t, n in counts.items() for _ in range(int(n))]
                st.markdown(chips(dets), unsafe_allow_html=True)


def page_chat() -> None:
    st.markdown('<div class="shield-header">Secure Chat</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="shield-subtext">Chat with an AI model safely. Every message is scanned and cleaned first, '
        "and critical secrets are blocked before they leave your machine.</div>",
        unsafe_allow_html=True,
    )

    if "chat_history" not in st.session_state:
        st.session_state["chat_history"] = []
    history = st.session_state["chat_history"]

    c1, c2, c3 = st.columns([2.4, 1.2, 1])
    with c1:
        restore = st.checkbox("Restore real values in the answer (stays on this computer)", value=False, key="chat_restore")
    with c2:
        st.caption(f"AI model: {os.getenv('LLM_PROVIDER', 'mock')}")
    with c3:
        if st.button("🗑️ Clear chat", use_container_width=True):
            st.session_state["chat_history"] = []
            st.rerun()

    pipe = getattr(ui_boost, "_pipeline_html", None)
    if not history:
        if pipe:
            st.markdown(pipe("REDACT"), unsafe_allow_html=True)
        st.caption("Try an example:")
        cols = st.columns(len(EXAMPLES))
        for col, (label, text) in zip(cols, EXAMPLES.items()):
            if col.button(label, use_container_width=True):
                st.session_state["chat_pending"] = text

    for msg in history:
        if msg["role"] == "user":
            with st.chat_message("user"):
                st.markdown(msg["text"])
        else:
            _render_assistant(msg)

    pending = st.session_state.pop("chat_pending", None)
    typed = st.chat_input("Message PromptShield. Sensitive data is removed before it reaches the AI.")
    prompt = (typed or pending or "").strip()
    if prompt:
        if len(prompt) > 5000:
            st.warning("Messages are limited to 5000 characters.")
            return
        history.append({"role": "user", "text": prompt})
        with st.chat_message("user"):
            st.markdown(prompt)
        with st.spinner("Scanning, cleaning and asking the model..."):
            result = _ask(prompt, restore)
        history.append({"role": "assistant", **result})
        st.rerun()
