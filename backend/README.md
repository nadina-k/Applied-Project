# Lightweight SAST Web App

Local web app for static vulnerability detection on uploaded Python, Java, and C/C++ files with:
- Dataset-driven rules built from:
  - `datasets/13870382` (CSV vulnerability corpus)
  - `datasets/C/testcases` (Juliet C/C++)
- Supports both single-source uploads and `.zip` archives (scans supported files inside archive)
- Active lightweight ML remediation model:
  - Trained from `vul_code -> patch` pairs in your dataset
  - Runs during scan to return finding-specific remediation text and confidence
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
