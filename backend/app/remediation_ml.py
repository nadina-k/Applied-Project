import csv
import gzip
import math
import pickle
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

from .config import (
    LANGUAGE_TO_CSV,
    ML_MAX_SAMPLES_PER_LANGUAGE,
    ML_MAX_VOCAB,
    ML_MIN_DF,
    REMEDIATION_MODEL_PATH,
)
from .mappings import normalize_cwe

csv.field_size_limit(100000000)

TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,40}")
SINK_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_\.]{1,60})\s*\(")
STOPWORDS = {
    "int",
    "void",
    "class",
    "public",
    "private",
    "static",
    "return",
    "true",
    "false",
    "null",
    "self",
    "this",
    "for",
    "while",
    "if",
    "else",
    "var",
    "const",
    "char",
    "string",
}


@dataclass
class TrainingSample:
    language: str
    cwe_id: str
    cwe_name: str
    cve_id: str
    snippet: str
    patch: str
    tokens: List[str]


class RemediationModel:
    def __init__(self, payload: Dict[str, object]):
        self.payload = payload
        self.vocab: Dict[str, int] = payload["vocab"]
        self.idf: List[float] = payload["idf"]
        self.samples: List[Dict[str, object]] = payload["samples"]
        self._sample_vectors: List[Dict[int, float]] = []
        self._by_language: Dict[str, List[int]] = defaultdict(list)
        self._by_language_cwe: Dict[Tuple[str, str], List[int]] = defaultdict(list)

        for idx, sample in enumerate(self.samples):
            vector = {int(k): float(v) for k, v in sample["vector"]}
            self._sample_vectors.append(vector)
            language = str(sample["language"]).lower()
            cwe_id = normalize_cwe(str(sample["cwe_id"]))
            self._by_language[language].append(idx)
            self._by_language_cwe[(language, cwe_id)].append(idx)

    @property
    def metadata(self) -> Dict[str, object]:
        return {
            "version": self.payload.get("version", "unknown"),
            "trained_at": self.payload.get("trained_at"),
            "sample_count": len(self.samples),
            "vocab_size": len(self.vocab),
        }

    @classmethod
    def train_from_datasets(cls) -> "RemediationModel":
        samples = _load_training_samples()
        if not samples:
            raise RuntimeError("No training samples found for remediation model.")

        vocab, idf = _build_vocab_and_idf(samples)
        serialized_samples = []
        for sample in samples:
            vector = _vectorize_tokens(sample.tokens, vocab, idf)
            if not vector:
                continue
            serialized_samples.append(
                {
                    "language": sample.language,
                    "cwe_id": sample.cwe_id,
                    "cwe_name": sample.cwe_name,
                    "cve_id": sample.cve_id,
                    "snippet": _collapse(sample.snippet, 180),
                    "patch": _collapse(sample.patch, 320),
                    "vector": [[idx, val] for idx, val in sorted(vector.items())],
                }
            )

        payload = {
            "version": "v1-remediation-retrieval",
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "vocab": vocab,
            "idf": idf,
            "samples": serialized_samples,
        }
        return cls(payload)

    def save(self, path: Path = REMEDIATION_MODEL_PATH) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(path, "wb") as handle:
            pickle.dump(self.payload, handle)

    @classmethod
    def load(cls, path: Path = REMEDIATION_MODEL_PATH) -> "RemediationModel":
        with gzip.open(path, "rb") as handle:
            payload = pickle.load(handle)
        return cls(payload)

    def recommend(self, snippet: str, cwe_id: str, language: str) -> Dict[str, object]:
        query_tokens = _tokenize(f"{language} {cwe_id} {snippet}")
        query_vec = _vectorize_tokens(query_tokens, self.vocab, self.idf)
        if not query_vec:
            return {
                "resolution": "ML model could not infer a strong fix for this snippet. Use strict input validation and safer APIs.",
                "confidence": 0.0,
                "reference": "",
                "patch_excerpt": "",
            }

        language_key = (language or "").lower()
        cwe_key = normalize_cwe(cwe_id)
        candidates = self._by_language_cwe.get((language_key, cwe_key), [])
        if len(candidates) < 10:
            candidates = self._by_language.get(language_key, [])
        if len(candidates) < 10:
            candidates = list(range(len(self.samples)))

        scored: List[Tuple[float, int]] = []
        for idx in candidates:
            score = _dot(query_vec, self._sample_vectors[idx])
            if score > 0:
                scored.append((score, idx))

        if not scored:
            return {
                "resolution": "ML model found no close secure fix match. Prefer strict sanitization and bounded/safe APIs for this operation.",
                "confidence": 0.0,
                "reference": "",
                "patch_excerpt": "",
            }

        scored.sort(key=lambda item: item[0], reverse=True)
        top_score, top_idx = scored[0]
        top_sample = self.samples[top_idx]
        patch_excerpt = _patch_excerpt(str(top_sample.get("patch", "")))
        cwe_name = str(top_sample.get("cwe_name", "")).strip()
        sink = _extract_sink(snippet)
        guidance = _contextual_guidance(cwe_key, sink, language_key)

        if patch_excerpt and guidance:
            resolution = f"{guidance} Example secure patch pattern: {patch_excerpt}"
        elif patch_excerpt:
            resolution = (
                f"ML-guided fix from similar {language_key.upper()} {cwe_key} cases"
                f" ({cwe_name or 'related weakness'}): {patch_excerpt}"
            )
        elif guidance:
            resolution = guidance
        else:
            resolution = (
                f"ML-guided suggestion for {cwe_key}: adopt the secure code path used in similar patched samples and avoid"
                " direct use of untrusted input in this sink."
            )

        reference = str(top_sample.get("cve_id") or "")
        confidence = round(min(0.99, max(0.05, top_score)), 2)

        return {
            "resolution": resolution,
            "confidence": confidence,
            "reference": reference,
            "patch_excerpt": patch_excerpt,
        }

    def enrich_scan_output(self, scan_output: Dict[str, object]) -> Dict[str, object]:
        findings = scan_output.get("findings", [])

        for finding in findings:
            finding_language = str(finding.get("language") or scan_output.get("summary", {}).get("language", "")).lower()
            rec = self.recommend(
                snippet=str(finding.get("snippet", "")),
                cwe_id=str(finding.get("cwe_id", "")),
                language=finding_language,
            )
            finding["ml_resolution"] = rec["resolution"]
            finding["ml_confidence"] = rec["confidence"]
            finding["ml_reference"] = rec["reference"]
            finding["ml_patch_excerpt"] = rec["patch_excerpt"]

        return scan_output


def load_or_train_model(force_retrain: bool = False, path: Path = REMEDIATION_MODEL_PATH) -> RemediationModel:
    if path.exists() and not force_retrain:
        return RemediationModel.load(path)

    model = RemediationModel.train_from_datasets()
    model.save(path)
    return model


def _load_training_samples() -> List[TrainingSample]:
    samples: List[TrainingSample] = []
    for language, csv_path in LANGUAGE_TO_CSV.items():
        if not csv_path.exists():
            continue

        seen = 0
        with csv_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                if seen >= ML_MAX_SAMPLES_PER_LANGUAGE:
                    break

                snippet = (row.get("vul_code") or "").strip()
                patch = (row.get("patch") or "").strip()
                if not snippet or not patch:
                    continue

                cwe_id = normalize_cwe(row.get("cwe_id", ""))
                if cwe_id == "CWE-000":
                    continue

                tokens = _tokenize(f"{language} {cwe_id} {snippet}")
                if not tokens:
                    continue

                samples.append(
                    TrainingSample(
                        language=language,
                        cwe_id=cwe_id,
                        cwe_name=(row.get("cwe_name") or "").strip(),
                        cve_id=(row.get("cve_id") or "").strip(),
                        snippet=snippet,
                        patch=patch,
                        tokens=tokens,
                    )
                )
                seen += 1

    return samples


def _build_vocab_and_idf(samples: List[TrainingSample]) -> Tuple[Dict[str, int], List[float]]:
    doc_count = len(samples)
    df = Counter()
    for sample in samples:
        df.update(set(sample.tokens))

    filtered_tokens = [
        token
        for token, freq in df.items()
        if freq >= ML_MIN_DF and freq <= int(doc_count * 0.7)
    ]
    filtered_tokens.sort(key=lambda tok: df[tok], reverse=True)
    selected = filtered_tokens[:ML_MAX_VOCAB]

    vocab = {token: idx for idx, token in enumerate(selected)}
    idf = [0.0] * len(vocab)
    for token, idx in vocab.items():
        token_df = df[token]
        idf[idx] = math.log((1 + doc_count) / (1 + token_df)) + 1.0

    return vocab, idf


def _tokenize(text: str) -> List[str]:
    tokens = []
    for token in TOKEN_RE.findall((text or "").lower()):
        if token in STOPWORDS:
            continue
        if len(token) <= 2:
            continue
        tokens.append(token)
    return tokens[:500]


def _vectorize_tokens(tokens: List[str], vocab: Dict[str, int], idf: List[float]) -> Dict[int, float]:
    counts = Counter(token for token in tokens if token in vocab)
    if not counts:
        return {}

    vec = {}
    norm = 0.0
    for token, count in counts.items():
        idx = vocab[token]
        tf = 1.0 + math.log(count)
        val = tf * idf[idx]
        vec[idx] = val
        norm += val * val

    if norm <= 0:
        return {}
    scale = 1.0 / math.sqrt(norm)
    for idx in list(vec.keys()):
        vec[idx] *= scale
    return vec


def _dot(a: Dict[int, float], b: Dict[int, float]) -> float:
    if len(a) > len(b):
        a, b = b, a
    return sum(val * b.get(idx, 0.0) for idx, val in a.items())


def _collapse(text: str, max_len: int) -> str:
    collapsed = re.sub(r"\s+", " ", text or "").strip()
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 3] + "..."


def _patch_excerpt(patch: str) -> str:
    collapsed = _collapse(patch, 260)
    if not collapsed:
        return ""

    statements = re.split(r"(?<=[;{}])\s+", collapsed)
    for stmt in statements:
        candidate = stmt.strip()
        if not candidate:
            continue
        lower = candidate.lower()
        if any(keyword in lower for keyword in ["sanitize", "escape", "validate", "prepare", "bound", "safe", "check"]):
            return _collapse(candidate, 190)

    return _collapse(collapsed, 190)


def _extract_sink(snippet: str) -> str:
    if not snippet:
        return ""
    for match in SINK_RE.finditer(snippet):
        token = match.group(1)
        lower = token.lower()
        if lower in {"if", "for", "while", "switch", "return"}:
            continue
        return token
    return ""


def _contextual_guidance(cwe_id: str, sink: str, language: str) -> str:
    sink_l = (sink or "").lower()
    language_l = (language or "").lower()

    if cwe_id == "CWE-918":
        return (
            "Treat outbound targets as untrusted: allowlist schemes/hosts, canonicalize URL/IP, block loopback/private ranges, "
            "and enforce strict timeout/redirect policies."
        )
    if cwe_id in {"CWE-78", "CWE-77", "CWE-94"}:
        return "Replace dynamic command/code execution with allowlisted operations and avoid passing raw user input to execution sinks."
    if cwe_id in {"CWE-89", "CWE-90"}:
        return "Use prepared statements only; remove string-built queries and validate query fragments against allowlists."
    if cwe_id in {"CWE-79", "CWE-80", "CWE-83"}:
        return "Apply output encoding for the target context and reject unsafe HTML/script payloads before rendering."
    if cwe_id in {"CWE-611"}:
        return "Disable XXE/DTD processing and external entities in the XML parser configuration before parsing untrusted documents."
    if cwe_id in {"CWE-22", "CWE-23", "CWE-36", "CWE-73"}:
        return "Canonicalize path inputs, enforce base-directory constraints, and reject traversal patterns before filesystem access."

    sink_advice = {
        "os.system": "Use subprocess with explicit argument arrays and a fixed allowlist instead of shell execution.",
        "system": "Avoid shell command execution and route through safe internal APIs with strict argument allowlists.",
        "runtime.getruntime": "Avoid Runtime.exec on user input; map requested actions to predefined command templates.",
        "exec": "Remove dynamic execution paths and replace with explicit function dispatch tables.",
        "eval": "Avoid eval/exec on untrusted text; parse with strict typed parsers.",
        "pickle.loads": "Do not deserialize untrusted bytes with pickle; use signed, schema-validated formats.",
        "yaml.load": "Use safe loader variants and validate schema before object construction.",
        "open": "Validate and canonicalize file paths, then enforce allowlisted directories/extensions.",
        "compile": "If this compiles dynamic patterns/code, bound complexity and reject untrusted expressions unless strictly validated.",
        "strcpy": "Replace unbounded copy calls with length-checked alternatives and explicit destination bounds checks.",
        "sprintf": "Use bounded formatting APIs and validate destination buffer sizes before writing.",
    }
    if sink_l in sink_advice:
        return sink_advice[sink_l]

    if language_l == "python":
        return "Validate untrusted data early, avoid dynamic execution/deserialization sinks, and prefer typed safe APIs."
    if language_l == "java":
        return "Remove reflective/dynamic execution paths for untrusted input and enforce strict parser/query safety controls."
    if language_l in {"cpp", "c"}:
        return "Use bounded memory/string APIs, explicit length checks, and strict validation before system or file operations."
    return ""
