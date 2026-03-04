# Lightweight SAST Web App

Local web app for static vulnerability detection on uploaded Python, Java, and C/C++ files with:
- Dataset-driven rules built from:
  - `datasets/13870382` (CSV vulnerability corpus)
  - `datasets/C/testcases` (Juliet C/C++)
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

## Notes
- First startup generates rules and stores them in `backend/app/data/generated_rules.json`.
- Scan history is stored in SQLite: `backend/app/data/sast.db`.
- Upload size limit is currently 2MB per file.
