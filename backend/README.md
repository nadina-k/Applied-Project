# Lightweight SAST Web App

Local web app for static vulnerability detection on uploaded/pasted Python, Java, and C/C++ code with:
- Dataset-driven rules built from:
  - `datasets/13870382` (CSV vulnerability corpus)
  - `datasets/C/testcases` (Juliet C/C++)
- Upload support for single files and `.zip` archives
- Paste-code scan mode (no file required)
- Active local ML remediation model (no external LLM required)
- CWE + OWASP category mapping
- Severity scoring (`Critical/High/Medium/Low/Info`)
- Dashboard with charts, preview highlighting, and finding detail pages
- PDF report export per scan
- User accounts with per-user scan history and role-based admin controls

## Auth and roles
- Superadmin (hardcoded):
  - Username: `Nadinak`
  - Password: `Nadina`
- Regular users can sign up/sign in and view only their own scan history.
- Superadmin can view all users and histories, create/delete users, and assign admin role.
- Admin users can create/delete standard users.

## 1) Install dependencies

```bash
cd /Users/nadinak/Projects/Applied\ Project/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 2) Run app (local)

```bash
cd /Users/nadinak/Projects/Applied\ Project/backend
source .venv/bin/activate
uvicorn app.main:app --reload --port 8000
```

Open: `http://127.0.0.1:8000`

## 3) Run on GitHub Codespaces (step-by-step)

1. Create/open your Codespace for this repository.
2. (Recommended) Add secret in Codespaces:
   - `Settings -> Secrets and variables -> Codespaces -> New secret`
   - Name: `NVIDIA_API_KEY`
   - Value: your NVIDIA API key
3. Open terminal in Codespaces and run:

```bash
cd /workspaces/Sast-/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Optional: set runtime vars in this terminal session
export NVIDIA_LLM_ENABLED=true
export NVIDIA_API_BASE_URL=https://integrate.api.nvidia.com/v1
export NVIDIA_MODEL=qwen/qwen3-coder-480b-a35b-instruct
export NVIDIA_TIMEOUT_SECONDS=180
export NVIDIA_TEMPERATURE=0.7
export NVIDIA_TOP_P=0.8
export NVIDIA_MAX_TOKENS=1024
export NVIDIA_TLS_VERIFY=true
export NVIDIA_TLS_ALLOW_INSECURE_FALLBACK=true

uvicorn app.main:app --host 0.0.0.0 --port 8000
```

4. In the Codespaces `Ports` tab:
   - Ensure port `8000` is forwarded.
   - Open the forwarded URL in browser.
5. Sign in with default superadmin:
   - Username: `Nadinak`
   - Password: `Nadina`
6. (Optional) Verify NVIDIA integration from terminal:

```bash
curl -sS http://127.0.0.1:8000/api/nvidia-llm/status
```

## Notes
- First startup generates rules and stores them in `backend/app/data/generated_rules.json`.
- First startup also trains/loads remediation model at `backend/app/data/remediation_model.pkl.gz`.
- If you do not commit raw datasets, keep `generated_rules.json` and `remediation_model.pkl.gz` in the repo so scans still work fully.
- Scan history and users are stored in SQLite: `backend/app/data/sast.db`.
- Upload size limit is 2MB per single file.
- ZIP upload limit is 25MB, with up to 250 supported files scanned from the archive.

## NVIDIA API for on-demand finding fixes
You can generate a code-specific fix per finding from the dashboard using NVIDIA hosted models.

Set environment variables before starting the app:
```bash
NVIDIA_LLM_ENABLED=true
NVIDIA_API_BASE_URL=https://integrate.api.nvidia.com/v1
NVIDIA_API_KEY=your_nvapi_key
NVIDIA_MODEL=qwen/qwen3-coder-480b-a35b-instruct
NVIDIA_TIMEOUT_SECONDS=180
NVIDIA_TEMPERATURE=0.7
NVIDIA_TOP_P=0.8
NVIDIA_MAX_TOKENS=1024
NVIDIA_TLS_VERIFY=true
NVIDIA_TLS_ALLOW_INSECURE_FALLBACK=true
```

If your Python/OpenSSL install cannot validate remote certs, keep `NVIDIA_TLS_ALLOW_INSECURE_FALLBACK=true` as a temporary workaround.

Useful endpoint:
- `GET /api/nvidia-llm/status` -> NVIDIA integration availability/config metadata

## ML endpoints
- `GET /api/ml/status`: model readiness + metadata
- `POST /api/ml/retrain`: retrain remediation model from datasets (admin/superadmin)
