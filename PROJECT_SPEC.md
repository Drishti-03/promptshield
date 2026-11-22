# PromptShield Specification

Real-time AI data protection: a user prompt is scanned for confidential info, redacted with placeholders, risk-scored, and a policy decides ALLOW / WARN / REDACT / BLOCK. Only the redacted prompt may reach an LLM.

## Stack (Python 3.11 only)
Streamlit (frontend), FastAPI + Uvicorn (backend), Regex, spaCy en_core_web_sm, Python ast, Hugging Face Transformers (distilbert-base-uncased), sentence-transformers (all-MiniLM-L6-v2), faiss-cpu, SQLite, Pytest, scikit-learn, plotly, python-dotenv, Bandit. Install torch CPU build: pip install torch --index-url https://download.pytorch.org/whl/cpu

## Structure
promptshield/ backend/(main.py, config.py, models.py, redactor.py, risk.py, database.py, llm_client.py, security.py, detectors/{regex,ner,code,bert,semantic}_detector.py, __init__.py with detect_all) | frontend/(app.py, styles.py, api.py) | data/ | scripts/ | tests/ | reports/ | docs/ | run.py | requirements.txt | README.md | .env.example | .gitignore

## Hard rules
1. Never store or log raw prompts. The DB stores only metadata (timestamp, risk level/score, decision, entity counts).
2. The placeholder-to-original mapping lives in memory for one request only. Never send the mapping or original sensitive text to the LLM, DB or logs.
3. Detection dict format: {type, text, start, end, source, confidence}. Overlaps resolved by priority: API_KEY > PASSWORD > CREDIT_CARD > AADHAAR > PAN > EMAIL > PHONE > IP_ADDRESS > CONFIDENTIAL_DOCUMENT > PERSON > ORG > GPE.
4. Regex gotchas: check Aadhaar (12 digits, optional spaces) BEFORE phone; phone = 10 digits with optional +91/0 prefix; generic tokens count as API_KEY only with a known prefix (sk-, AKIA, ghp_, xox, AIza) or next to words like key/token/secret. Never flag git hashes, UUIDs or plain numbers alone.
5. spaCy misses lowercase names, so add context rules (e.g. "salary of X", "send to X", "contact X"). Common words like "Python" or "Monday" must not be flagged.
6. Load all models once at app startup (FastAPI lifespan) and reuse them.
7. All thresholds/weights live in backend/config.py; secrets live in .env (never hardcoded; .env is gitignored).
8. Every endpoint except /health needs header X-API-Key matching the env var API_KEY. Validate input (max 5000 chars), simple in-memory rate limiting.
9. Placeholders preserve meaning: "Summarize Ravi's salary report and send it to ravi@company.com" -> "Summarize [PERSON_1]'s [CONFIDENTIAL_DOCUMENT_1] and send it to [EMAIL_1]". Same value -> same placeholder.
10. `python run.py` must start backend (port 8000) and Streamlit (port 8501) together.

## UI rules
Dark theme, cyan/purple accent, Inter font, gradient hero header, rounded cards with soft shadows and hover effects, wide layout, colour-coded entity badges, friendly errors when the backend is down. Use st.session_state for example buttons (set the text area's key in session_state). Cache API calls where sensible. All CSS in frontend/styles.py.

## Definition of done for every stage
pytest passes, `python run.py` works, requirements.txt updated, short summary of what changed, then I commit to git.
