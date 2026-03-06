# Lightweight SAST Web App

Local web app for static vulnerability detection on uploaded Python, Java, and C/C++ files with:
- Dataset-driven rules built from:
  - `datasets/13870382` (CSV vulnerability corpus)
  - `datasets/C/testcases` (Juliet C/C++)
- Supports both single-source uploads and `.zip` archives (scans supported files inside archive)
- Active lightweight ML remediation model:
  - Trained from `vul_code -> patch` pairs in your dataset
  - Runs during scan to return finding-specific remediation text and confidence
- Optional Groq LLM remediation with automatic fallback across multiple models
- CWE + OWASP category mapping
- Severity scoring (`Critical/High/Medium/Low/Info`)
- Dashboard with findings and distributions
- PDF report export per scan

## 1) Install dependencies

```bash
cd /Users/nadinak/Projects/Applied\ Project/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 2) Run app

```bash
cd /Users/nadinak/Projects/Applied\ Project/backend
source .venv/bin/activate
uvicorn app.main:app --reload --port 8000
```

Open: `http://127.0.0.1:8000`

## 3) Run on GitHub Codespaces

```bash
cd /workspaces/Sast-/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Then open the Codespaces `Ports` tab, forward port `8000`, and open the forwarded URL.

## 4) Enable Groq LLM remediation (optional)

Set environment variables before starting the app:

```bash
export GROQ_API_KEY="your_groq_api_key"
export GROQ_MODELS="llama-3.3-70b-versatile,meta-llama/llama-4-scout-17b-16e-instruct,llama-3.1-8b-instant,openai/gpt-oss-20b"
export GROQ_TIMEOUT_SECONDS=22
export GROQ_MAX_FINDINGS_PER_SCAN=24
```

Behavior:
- For each finding, app tries the first model.
- If model fails/rate-limits/quota/errors/returns unusable output, it automatically shifts to the next model.
- If all models fail, app falls back to local ML/rule recommendations.

## Notes
- First startup generates rules and stores them in `backend/app/data/generated_rules.json`.
- First startup also trains/loads remediation model at `backend/app/data/remediation_model.pkl.gz`.
- If you do not commit raw datasets, keep `generated_rules.json` and `remediation_model.pkl.gz` in the repo so scans still work fully.
- Scan history is stored in SQLite: `backend/app/data/sast.db`.
- Upload size limit is currently 2MB per file.
- ZIP upload limit is 25MB, with up to 250 supported files scanned from the archive.

## ML endpoints
- `GET /api/ml/status`: model readiness + metadata
- `POST /api/ml/retrain`: retrain remediation model from datasets

## LLM endpoint
- `GET /api/llm/status`: Groq LLM readiness + active fallback model list
- `GET /api/llm/test`: connectivity/model test (helps verify API key + model fallback behavior)
