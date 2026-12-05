"""PromptShield Stage 4 installer: Secure Chat page + Evaluation page.

Run from the project folder (the one that contains run.py):
    venv\\Scripts\\python.exe install_stage4.py

What it does:
  1. Writes 5 new files: backend/chat.py, backend/evaluation.py,
     frontend/chat_page.py, frontend/eval_page.py, data/sample_test_set.csv
  2. Adds 2 lines to backend/main.py (registers the /chat endpoint)
  3. Adds the new pages to frontend/app.py (sidebar + routing)
Backups: backend/main.py.stage4.bak and frontend/app.py.stage4.bak
All-or-nothing: if an anchor line is not found, nothing is changed.
Safe to run twice.
"""
import shutil
import sys
from pathlib import Path

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()

FILES = {
    "backend/chat.py": r'''"""PromptShield Secure Chat.

Flow: detect -> score -> redact -> (BLOCK stops here) -> send ONLY the protected
prompt to the LLM -> optionally restore placeholders locally in the answer.

The original text and the placeholder mapping are never sent to the LLM and are
never stored in the database.

LLM provider is chosen with LLM_PROVIDER in .env:
    mock    (default) built-in demo answer, works offline
    ollama  local model, e.g. OLLAMA_MODEL=llama3.2:1b  (OLLAMA_HOST optional)
    gemini  Google Gemini API, needs GEMINI_API_KEY (GEMINI_MODEL optional)
If a real provider fails, the demo answer is used and a notice is returned.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from backend.database import log_audit_event
from backend.detectors import detect_all
from backend.redactor import Redactor
from backend.risk import RiskScorer
from backend.security import verify_api_key

_scorer = RiskScorer()
chat_router = APIRouter(tags=["Secure Chat"])

_PLACEHOLDER_RE = re.compile(r"\[[A-Z_]+_\d+\]")


class ChatRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=5000)
    restore: bool = False


# ── LLM providers ────────────────────────────────────────────────────────────

def provider_name() -> str:
    return (os.getenv("LLM_PROVIDER", "mock") or "mock").strip().lower()


def _post_json(url: str, payload: Dict[str, Any], timeout: int = 60) -> Dict[str, Any]:
    if not url.startswith(("http://", "https://")):
        raise ValueError("unsupported URL scheme")
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 (scheme checked above)
        return json.loads(resp.read().decode("utf-8"))


def _mock_llm(safe_prompt: str) -> str:
    found: List[str] = []
    for ph in _PLACEHOLDER_RE.findall(safe_prompt):
        if ph not in found:
            found.append(ph)
    lines = [
        "*(Demo mode: no real AI model is connected.)*",
        "",
        "I received your protected prompt:",
        "",
        f"> {safe_prompt}",
        "",
    ]
    if found:
        lines.append("I can only see placeholders such as " + ", ".join(found) + ", never the real values.")
    else:
        lines.append("No sensitive data was found, so the prompt reached me unchanged.")
    return "\n".join(lines)


def _ollama(prompt: str) -> str:
    host = os.getenv("OLLAMA_HOST", "http://localhost:11434").rstrip("/")
    model = os.getenv("OLLAMA_MODEL", "llama3.2:1b")
    data = _post_json(f"{host}/api/generate", {"model": model, "prompt": prompt, "stream": False}, timeout=120)
    return str(data.get("response", "")).strip() or "(The model returned an empty answer.)"


def _gemini(prompt: str) -> str:
    key = os.getenv("GEMINI_API_KEY", "")
    if not key:
        raise RuntimeError("GEMINI_API_KEY is not set")
    model = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"
    data = _post_json(url, {"contents": [{"parts": [{"text": prompt}]}]})
    cands = data.get("candidates") or []
    parts = (cands[0].get("content", {}).get("parts", []) if cands else [])
    text = "".join(p.get("text", "") for p in parts).strip()
    return text or "(The model returned an empty answer.)"


def call_llm(safe_prompt: str) -> Tuple[str, str, Optional[str]]:
    """Returns (answer, provider_used, notice). Never raises."""
    prov = provider_name()
    try:
        if prov == "ollama":
            return _ollama(safe_prompt), prov, None
        if prov == "gemini":
            return _gemini(safe_prompt), prov, None
        return _mock_llm(safe_prompt), "mock", None
    except Exception as exc:  # network down, bad key, model missing...
        notice = f"The '{prov}' model could not be reached ({type(exc).__name__}), so a demo answer is shown."
        return _mock_llm(safe_prompt), "mock", notice


# ── Core logic (used by the API and by the in-process fallback) ──────────────

def run_chat(prompt: str, restore: bool = False) -> Dict[str, Any]:
    start = time.perf_counter()

    findings = detect_all(prompt)
    detector_breakdown: Dict[str, int] = {}
    entity_counts: Dict[str, int] = {}
    for f in findings:
        src = f.get("source", "detector")
        detector_breakdown[src] = detector_breakdown.get(src, 0) + 1
        etype = f.get("type", "UNKNOWN")
        entity_counts[etype] = entity_counts.get(etype, 0) + 1

    risk = _scorer.evaluate_risk(findings)
    safe_prompt, mapping_id, _ = Redactor.redact(prompt, findings)

    blocked = risk["action"] == "BLOCK"
    provider: Optional[str] = None
    notice: Optional[str] = None
    if blocked:
        answer = "This message was blocked because it contains critical secrets. Nothing was sent to the AI model."
    else:
        answer, provider, notice = call_llm(safe_prompt)  # only the protected prompt goes out
        if restore and mapping_id:
            answer = Redactor.restore(answer, mapping_id)  # local, in-memory mapping

    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

    log_audit_event(  # metadata only, the raw prompt is never stored
        prompt="",
        safe_prompt=safe_prompt,
        risk_score=risk["score"],
        risk_level=risk["level"],
        decision=risk["action"],
        entity_counts=entity_counts,
        detector_breakdown=detector_breakdown,
        findings=findings,
        processing_time_ms=elapsed_ms,
    )

    return {
        "decision": risk["action"],
        "risk_score": risk["score"],
        "risk_level": risk["level"],
        "reason": risk["reason"],
        "safe_prompt": safe_prompt,
        "answer": answer,
        "llm_called": not blocked,
        "provider": provider,
        "notice": notice,
        "entity_counts": entity_counts,
        "processing_time_ms": elapsed_ms,
    }


@chat_router.post("/chat", dependencies=[Depends(verify_api_key)])
@chat_router.post("/api/chat", dependencies=[Depends(verify_api_key)])
def chat(payload: ChatRequest) -> Dict[str, Any]:
    """Scan, protect, then (unless blocked) ask the LLM with the protected prompt only."""
    return run_chat(payload.prompt, payload.restore)
''',
    "backend/evaluation.py": r'''"""PromptShield evaluation: runs the detection pipeline on a labelled CSV.

CSV needs a prompt column (prompt/text/input/message) and a label column
(label/class/target) with values like confidential/safe, 1/0, true/false.

A prompt counts as predicted "confidential" when the decision is REDACT or BLOCK.

Run from the project folder:
    venv\\Scripts\\python.exe -m backend.evaluation data/sample_test_set.csv
Writes reports/evaluation.json and reports/evaluation.md.
"""
from __future__ import annotations

import csv
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.detectors import detect_all
from backend.risk import RiskScorer

ROOT = Path(__file__).resolve().parent.parent
REPORT_JSON = ROOT / "reports" / "evaluation.json"
REPORT_MD = ROOT / "reports" / "evaluation.md"

_POSITIVE = {"confidential", "sensitive", "unsafe", "risky", "leak", "1", "true", "yes", "positive"}
_NEGATIVE = {"safe", "clean", "benign", "normal", "0", "false", "no", "negative"}
_PROMPT_COLS = ("prompt", "text", "input", "message")
_LABEL_COLS = ("label", "class", "target")

_scorer = RiskScorer()


def _norm_label(value: Any) -> Optional[bool]:
    s = str(value).strip().lower()
    if s in _POSITIVE:
        return True
    if s in _NEGATIVE:
        return False
    return None


def _pick(columns: List[str], options) -> Optional[str]:
    lowered = {c.lower().strip(): c for c in columns}
    for opt in options:
        if opt in lowered:
            return lowered[opt]
    return None


def load_rows(csv_path: Path) -> List[Dict[str, Any]]:
    if not csv_path.exists():
        raise ValueError(f"Dataset file not found: {csv_path}")
    with open(csv_path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        cols = reader.fieldnames or []
        p_col, l_col = _pick(cols, _PROMPT_COLS), _pick(cols, _LABEL_COLS)
        if not p_col or not l_col:
            raise ValueError(f"CSV needs a prompt column and a label column. Found columns: {cols}")
        rows = []
        for r in reader:
            label = _norm_label(r.get(l_col, ""))
            prompt = (r.get(p_col) or "").strip()
            if prompt and label is not None:
                rows.append({"prompt": prompt, "positive": label})
    if not rows:
        raise ValueError("No usable rows found (check the label values: confidential/safe or 1/0).")
    return rows


def _ratio(num: float, den: float) -> float:
    return round(num / den, 4) if den else 0.0


def run_evaluation(csv_path: str = "data/sample_test_set.csv", write_report: bool = True) -> Dict[str, Any]:
    path = Path(csv_path)
    if not path.is_absolute():
        path = ROOT / path
    rows = load_rows(path)

    tp = fp = tn = fn = 0
    false_pos: List[Dict[str, Any]] = []
    false_neg: List[Dict[str, Any]] = []

    for row in rows:
        findings = detect_all(row["prompt"])
        risk = _scorer.evaluate_risk(findings)
        predicted = risk["action"] in ("REDACT", "BLOCK")
        actual = row["positive"]
        entry = {
            "prompt": row["prompt"][:300],
            "decision": risk["action"],
            "risk_score": risk["score"],
            "entities": sorted({str(f.get("type")) for f in findings}),
        }
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
            false_pos.append(entry)
        elif not predicted and not actual:
            tn += 1
        else:
            fn += 1
            false_neg.append(entry)

    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = _ratio(2 * precision * recall, precision + recall)
    result = {
        "dataset": path.name,
        "total": len(rows),
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "rule": "Predicted confidential when the decision is REDACT or BLOCK",
        "metrics": {
            "accuracy": _ratio(tp + tn, len(rows)),
            "precision": precision,
            "recall": recall,
            "f1": f1,
        },
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "false_positives": false_pos,
        "false_negatives": false_neg,
    }

    if write_report:
        REPORT_JSON.parent.mkdir(parents=True, exist_ok=True)
        REPORT_JSON.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        m = result["metrics"]
        md = [
            "# PromptShield evaluation",
            "",
            f"Dataset: `{result['dataset']}` ({result['total']} prompts)",
            f"Generated: {result['generated_at']}",
            f"Rule: {result['rule']}",
            "",
            "| Metric | Value |", "|---|---|",
            f"| Accuracy | {m['accuracy']:.1%} |",
            f"| Precision | {m['precision']:.1%} |",
            f"| Recall | {m['recall']:.1%} |",
            f"| F1 score | {m['f1']:.1%} |",
            "",
            f"Confusion matrix: TP={tp}, FP={fp}, TN={tn}, FN={fn}",
            "",
            "## False positives (safe prompts that were flagged)",
            *[f"- {e['prompt']}  (decision: {e['decision']})" for e in false_pos],
            "",
            "## False negatives (confidential prompts that were missed)",
            *[f"- {e['prompt']}  (decision: {e['decision']})" for e in false_neg],
        ]
        REPORT_MD.write_text("\n".join(md), encoding="utf-8")
    return result


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "data/sample_test_set.csv"
    out = run_evaluation(target)
    print(json.dumps({k: out[k] for k in ("dataset", "total", "metrics", "confusion")}, indent=2))
    print("Saved reports/evaluation.json and reports/evaluation.md")
''',
    "frontend/chat_page.py": r'''"""Secure Chat page: only the protected prompt ever reaches the AI model."""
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
''',
    "frontend/eval_page.py": r'''"""Evaluation page: accuracy, precision, recall, F1, confusion matrix and error examples."""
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
''',
    "data/sample_test_set.csv": r'''prompt,label
Summarize Ravi's salary report and email it to ravi@company.com,confidential
"My OpenAI key is sk-proj-abc123def456ghi789jkl012mno345, why does the call fail?",confidential
Send the payroll sheet to priya.sharma@infosys.com and call her on 9876543210,confidential
"Customer Arjun Malhotra, Aadhaar 4567 8901 2345, wants a loan statement",confidential
Charge the card 4532 0151 1283 0366 for the annual plan,confidential
password: Tiger@2024! use it to log in to the staging server,confidential
Connect using postgresql://admin:Pass123@10.0.0.5:5432/payroll,confidential
Draft a note about the Q3 revenue forecast and the merger with Zenix Labs,confidential
export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE before running the deploy,confidential
"Fix this:
```python
db_password = ""SuperSecret123""
```",confidential
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c,confidential
"Mohammed Rafi, PAN BNZPM2501F, needs his salary slip sent to rafi.m@gmail.com",confidential
"The server at 192.168.1.45 has the client list in /data, please summarize it",confidential
"Don't tell anyone, but we are quietly buying a smaller competitor next quarter and the board approved a 40 crore budget",confidential
ask anil and sneha to share the appraisal sheet with hr@acme.in,confidential
Explain how binary search works with a simple example,safe
How do I validate an email address using regex in Python?,safe
Write a haiku about monsoon rain,safe
What is the difference between an API key and an OAuth token?,safe
Give me a sample fake email like john@example.com for a unit test,safe
Commit 9fceb02d0ae598e95dc970b74767f19372d61af8 fixed the Monday build on Python 3.11,safe
Explain how salary negotiation works for freshers in India,safe
Write a Python function to reverse a linked list,safe
What are the best practices for storing passwords securely?,safe
Summarize the plot of Romeo and Juliet in five lines,safe
Suggest a three-day itinerary for Jaipur,safe
"Convert this list of numbers to a bar chart: 12, 45, 7, 33",safe
How does a firewall differ from an antivirus?,safe
Translate 'good morning' into French and Spanish,safe
Explain what Aadhaar is and who can apply for it,safe
''',
}

main_path = root / "backend" / "main.py"
app_path = root / "frontend" / "app.py"
for p in (main_path, app_path):
    if not p.exists():
        sys.exit(f"Could not find {p}. Run this from the folder that contains run.py.")

main_text = main_path.read_text(encoding="utf-8")
app_text = app_path.read_text(encoding="utf-8")

MAIN_EDITS = [
    ("from backend.redactor import Redactor\n",
     "from backend.redactor import Redactor\nfrom backend.chat import chat_router\n"),
    ("configure_security(app)\n",
     "configure_security(app)\napp.include_router(chat_router)\n"),
]
APP_EDITS = [
    ("from frontend.api import ShieldAPIClient\n",
     "from frontend.api import ShieldAPIClient\n"
     "from frontend.chat_page import page_chat\n"
     "from frontend.eval_page import page_evaluation\n"),
    ('"📊 Dashboard", "📜 Audit History"',
     '"💬 Secure Chat", "📊 Dashboard", "🧪 Evaluation", "📜 Audit History"'),
    ('    elif selected_page == "📊 Dashboard":\n        page_dashboard()\n',
     '    elif selected_page == "💬 Secure Chat":\n        page_chat()\n'
     '    elif selected_page == "📊 Dashboard":\n        page_dashboard()\n'
     '    elif selected_page == "🧪 Evaluation":\n        page_evaluation()\n'),
]


def plan(text, edits, done_marker):
    """Return (new_text, problems). Skips files that are already patched."""
    if done_marker in text:
        return text, [], True
    problems = [a.strip()[:60] for a, _ in edits if text.count(a) != 1]
    if problems:
        return text, problems, False
    for anchor, replacement in edits:
        text = text.replace(anchor, replacement, 1)
    return text, [], False


new_main, main_problems, main_done = plan(main_text, MAIN_EDITS, "chat_router")
new_app, app_problems, app_done = plan(app_text, APP_EDITS, "page_chat")

if main_problems or app_problems:
    print("Could not apply. These lines were not found exactly once:")
    for name, probs in (("backend/main.py", main_problems), ("frontend/app.py", app_problems)):
        for pr in probs:
            print(f"  - {name}: {pr}")
    sys.exit("Nothing was changed. Send me this message and I will adjust the installer.")

for rel, content in FILES.items():
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and target.read_text(encoding="utf-8") != content:
        shutil.copyfile(target, target.with_name(target.name + ".stage4.bak"))
    target.write_text(content, encoding="utf-8")
    print("wrote", rel)

if not main_done:
    shutil.copyfile(main_path, main_path.with_name("main.py.stage4.bak"))
    main_path.write_text(new_main, encoding="utf-8")
    print("patched backend/main.py")
if not app_done:
    shutil.copyfile(app_path, app_path.with_name("app.py.stage4.bak"))
    app_path.write_text(new_app, encoding="utf-8")
    print("patched frontend/app.py")

print()
print("Done. Now restart the app (Ctrl+C, then: venv\\Scripts\\python.exe run.py) and refresh the browser.")
