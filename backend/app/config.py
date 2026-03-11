from pathlib import Path
import os

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATASETS_ROOT = PROJECT_ROOT / "datasets"
CSV_DATASET_DIR = DATASETS_ROOT / "13870382"
JULIET_TESTCASES_DIR = DATASETS_ROOT / "C" / "testcases"

APP_DIR = Path(__file__).resolve().parent
APP_DATA_DIR = APP_DIR / "data"
RULES_CACHE_PATH = APP_DATA_DIR / "generated_rules.json"
DB_PATH = APP_DATA_DIR / "sast.db"
REMEDIATION_MODEL_PATH = APP_DATA_DIR / "remediation_model.pkl.gz"

APP_DATA_DIR.mkdir(parents=True, exist_ok=True)

SUPPORTED_LANGUAGES = {"python", "java", "cpp"}
EXTENSION_TO_LANGUAGE = {
    ".py": "python",
    ".java": "java",
    ".c": "cpp",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".h": "cpp",
    ".hpp": "cpp",
}

LANGUAGE_TO_CSV = {
    "python": CSV_DATASET_DIR / "data_Python.csv",
    "java": CSV_DATASET_DIR / "data_Java.csv",
    "cpp": CSV_DATASET_DIR / "data_C++.csv",
}

MAX_FINDINGS_PER_SCAN = 300
MAX_UPLOAD_SIZE_BYTES = 2 * 1024 * 1024
MAX_ZIP_UPLOAD_SIZE_BYTES = 25 * 1024 * 1024
MAX_ZIP_FILES = 250
MAX_ZIP_MEMBER_SIZE_BYTES = 1 * 1024 * 1024

ML_MAX_SAMPLES_PER_LANGUAGE = 2500
ML_MAX_VOCAB = 12000
ML_MIN_DF = 2


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


NVIDIA_LLM_ENABLED = _env_flag("NVIDIA_LLM_ENABLED", default=True)
NVIDIA_API_BASE_URL = os.getenv("NVIDIA_API_BASE_URL", "https://integrate.api.nvidia.com/v1").rstrip("/")
NVIDIA_API_KEY = os.getenv("NVIDIA_API_KEY", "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").strip()
NVIDIA_MODEL = os.getenv("NVIDIA_MODEL", "qwen/qwen3-coder-480b-a35b-instruct").strip()
NVIDIA_TIMEOUT_SECONDS = float(os.getenv("NVIDIA_TIMEOUT_SECONDS", "180"))
NVIDIA_TEMPERATURE = float(os.getenv("NVIDIA_TEMPERATURE", "0.7"))
NVIDIA_TOP_P = float(os.getenv("NVIDIA_TOP_P", "0.8"))
NVIDIA_MAX_TOKENS = int(os.getenv("NVIDIA_MAX_TOKENS", "1024"))
NVIDIA_TLS_VERIFY = _env_flag("NVIDIA_TLS_VERIFY", default=True)
NVIDIA_TLS_ALLOW_INSECURE_FALLBACK = _env_flag("NVIDIA_TLS_ALLOW_INSECURE_FALLBACK", default=True)
