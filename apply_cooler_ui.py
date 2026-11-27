"""Wires the PromptShield UI v2 into frontend/app.py.

Run from the project folder (the one containing run.py):
    venv\\Scripts\\python.exe apply_cooler_ui.py

- Makes a backup first: frontend/app.py.bak
- All-or-nothing: if any anchor line is not found, nothing is changed.
- Safe to run twice.
To undo: copy frontend/app.py.bak back over frontend/app.py.
"""
import re
import shutil
import sys
from pathlib import Path

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
app_path = root / "frontend" / "app.py"
boost_path = root / "frontend" / "ui_boost.py"

if not app_path.exists():
    sys.exit(f"Could not find {app_path}. Run this from the folder that contains run.py.")
if not boost_path.exists():
    sys.exit(f"Could not find {boost_path}. Copy the new ui_boost.py into the frontend folder first.")

text = app_path.read_text(encoding="utf-8")

if "ui_boost.insight_row(" in text:
    sys.exit("UI v2 is already applied. Nothing to do.")

# 1) remove the old appended v1 block (it ran after main(), so it never styled the first render)
text = re.sub(r"\n*# --- UI boost ---.*\Z", "\n", text, flags=re.DOTALL)

# 2) (anchor, replacement) pairs
edits = [
    (
        "from frontend.api import ShieldAPIClient\n",
        "from frontend.api import ShieldAPIClient\nfrom frontend import ui_boost\n",
    ),
    (
        "st.markdown(CYBER_CSS, unsafe_allow_html=True)\n",
        "st.markdown(CYBER_CSS, unsafe_allow_html=True)\nui_boost.inject()\n",
    ),
    (
        "    st.markdown('<div class=\"shield-header\">Prompt Security Analyzer</div>', unsafe_allow_html=True)\n",
        "    ui_boost.hero()\n",
    ),
    (
        "        # ── Policy Reason Container",
        "        ui_boost.insight_row(risk_score, risk_level, decision, detections)\n\n"
        "        # ── Policy Reason Container",
    ),
    (
        "                    st.session_state[\"last_result\"] = result\n",
        "                    st.session_state[\"last_result\"] = result\n"
        "                    ui_boost.on_result(result)\n",
    ),
]

missing = [a.strip()[:60] for a, _ in edits if text.count(a) != 1]
if missing:
    print("Could not apply: these lines were not found exactly once in app.py:")
    for m in missing:
        print("  -", m)
    sys.exit("Nothing was changed. Send me this message and I will adjust the script.")

for anchor, replacement in edits:
    text = text.replace(anchor, replacement, 1)

shutil.copyfile(app_path, app_path.with_suffix(".py.bak"))
app_path.write_text(text, encoding="utf-8")
print("Done. Backup saved as frontend/app.py.bak")
print("Now refresh http://localhost:8501 (or restart: python run.py).")
