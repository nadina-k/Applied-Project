from pathlib import Path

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

GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
GROQ_DEFAULT_MODELS = [
    "llama-3.3-70b-versatile",
    "meta-llama/llama-4-scout-17b-16e-instruct",
    "llama-3.1-8b-instant",
    "openai/gpt-oss-20b",
]
LLM_TIMEOUT_SECONDS = 22
LLM_MAX_FINDINGS_PER_SCAN = 24
