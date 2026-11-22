# PromptShield – Real-Time AI Data Protection

PromptShield is an enterprise-grade real-time cybersecurity firewall and data loss prevention (DLP) layer positioned between users and Large Language Models (LLMs). It intercepts raw prompts, inspects them through a multi-layer detection pipeline, and replaces sensitive data with utility-preserving placeholders before communicating with external AI models.

---

## 🚀 Key Features Implemented (Phase 1 to 5)

1. **Layer 1: Regex Pattern Detection**
   - High-precision detection of RFC 5322 emails, international & Indian phone numbers, credentials, passwords, and credit cards.
   - Dedicated signatures for API keys: OpenAI (`sk-...`), AWS (`AKIA...`), GitHub (`ghp_...`), Slack (`xox...`), and generic Bearer/JWT tokens.

2. **Layer 2: Named Entity Recognition (NER)**
   - Linguistic entity extraction for Person names (`PERSON`), Organizations (`ORG`), and Locations (`GPE`/`LOCATION`).
   - Integrated spaCy pipeline with rule-based fallback.

3. **Layer 3: Contextual Business Confidentiality Classifier**
   - Heuristic classification of sensitive enterprise topics:
     - **Financial Data:** Salaries, payroll, compensation, EBITDA, revenue, gross margins, valuation.
     - **Corporate Strategy:** M&A, acquisitions, board meeting minutes, due diligence, unreleased quarterly forecasts.
     - **HR & Legal Records:** Severance packages, termination notices, non-disclosure agreements (NDAs), trade secrets.

4. **Layer 4: Source Code & Credential Detection using Python AST**
   - Parses code blocks in prompts using Python's Abstract Syntax Tree (`ast`).
   - Identifies hardcoded secrets, credentials, and API keys assigned to variables inside code blocks.
   - Detects database connection strings (`postgresql://`, `mysql://`, `mongodb://`).
   - Flags proprietary function and class definitions.

5. **Security Engine & Policy Enforcement**
   - **Risk Scoring:** Computes risk score (0.0 to 1.0) and assigns risk tiers: **LOW** (0.00–0.34), **MEDIUM** (0.35–0.69), and **HIGH** (0.70–1.00).
   - **Enforcement Decisions:**
     - `ALLOW`: Clean, non-sensitive prompts.
     - `WARN`: Low-risk or contextual warnings.
     - `REDACT`: Replaces sensitive entities with consistent, typed placeholders (e.g., `[PERSON_1]`, `[EMAIL_1]`).
     - `BLOCK`: Immediately terminates requests containing critical leaks (e.g. database credentials or exposed API keys).
   - **Consistent Placeholders & Local Restoration:** Identical entity occurrences receive the same indexed placeholder. Ephemeral placeholder mappings remain strictly local and are never transmitted to external LLMs.

6. **Full-Stack Web Interface & API**
   - **FastAPI REST Backend (`http://127.0.0.1:8000`)**:
     - `POST /api/analyze`
     - `POST /api/sanitize`
     - `POST /api/restore`
     - `GET /api/audit-logs`
     - `GET /api/stats`
     - `GET /api/health`
   - **Streamlit Frontend Dashboard (`http://localhost:8501`)**:
     - **Prompt Analyzer:** Interactive playground with risk meter, entity breakdown chips, diff viewer, and local de-anonymization simulator.
     - **Detection History:** Filterable SQLite audit logs.
     - **Security Insights:** Interactive Plotly telemetry charts (risk level breakdown, action distribution, top intercepted categories).
     - **Settings & Policies:** Configurable thresholds and active rule viewers.
     - **Architecture & About:** Pipeline documentation and security guarantees.

---

## 🛠️ Project Structure

```text
PromptShield/
├── backend/
│   └── app/
│       ├── __init__.py
│       ├── main.py                     # FastAPI application entrypoint
│       ├── config.py                   # Risk thresholds & rule catalogs
│       ├── api/
│       │   ├── __init__.py
│       │   └── routes.py               # REST endpoints
│       ├── core/
│       │   ├── __init__.py
│       │   ├── regex_detector.py       # Layer 1: Regex pattern matcher
│       │   ├── ner_detector.py         # Layer 2: spaCy / Linguistic NER
│       │   ├── context_classifier.py   # Layer 3: Contextual business rules
│       │   └── ast_code_analyzer.py    # Layer 4: Python AST code & credential scanner
│       ├── engine/
│       │   ├── __init__.py
│       │   ├── placeholder_manager.py  # Placeholder generator & local restorer
│       │   └── policy_engine.py        # Master policy & risk classification
│       └── db/
│           ├── __init__.py
│           └── database.py             # SQLite persistence & audit logging
├── frontend/
│   ├── app.py                          # Streamlit 5-page dashboard
│   ├── components/
│   │   ├── __init__.py
│   │   └── ui_elements.py              # Cybersecurity CSS & badge renderers
│   └── services/
│       ├── __init__.py
│       └── api_client.py               # API client with automatic in-process fallback
├── data/
│   └── synthetic_dataset.csv           # Benchmark testing prompts
├── tests/
│   ├── __init__.py
│   └── test_promptshield.py            # Automated pytest suite (14 test cases)
├── requirements.txt                    # Project dependencies
└── README.md
```

---

## ⚡ Quickstart Guide

### 1. Activate Virtual Environment
```powershell
.\.venv\Scripts\Activate.ps1
```

### 2. Start the FastAPI Backend
```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
```
API Documentation will be available at: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

### 3. Start the Streamlit Frontend
```powershell
.\.venv\Scripts\python.exe -m streamlit run frontend/app.py --server.port 8501
```
Access the web console at: [http://localhost:8501](http://localhost:8501)

### 4. Run the Test Suite
```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_promptshield.py -v
```

---

## 🔮 Upcoming Phases (Remaining 6 Days)
- **BERT Contextual Classifier:** Fine-tuned Hugging Face transformer model for nuanced business document classification.
- **Sentence Transformers & FAISS:** Vector similarity search against corporate knowledge bases for detecting paraphrased leaks.
- **Advanced CodeBERT Integration:** Deep neural semantic analysis of source code.
- **Ollama / External LLM Gateway:** Pluggable connector to live LLMs sending strictly sanitized prompts.
- **Benchmark Evaluation:** Precision, recall, and F1-score reports across the synthetic dataset.
