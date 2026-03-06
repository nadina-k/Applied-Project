import json
import os
import re
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .config import GROQ_API_URL, GROQ_DEFAULT_MODELS, LLM_MAX_FINDINGS_PER_SCAN, LLM_TIMEOUT_SECONDS

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
JSON_RE = re.compile(r"\{.*\}", re.DOTALL)


@dataclass
class GroqRemediatorConfig:
    api_key: str
    api_url: str
    models: List[str]
    timeout_seconds: int
    max_findings_per_scan: int


class GroqRemediator:
    def __init__(self, config: GroqRemediatorConfig):
        self.config = config
        self._cache: Dict[Tuple[str, str, str], Dict[str, object]] = {}

    @property
    def metadata(self) -> Dict[str, object]:
        return {
            "provider": "groq",
            "enabled": True,
            "models": self.config.models,
            "timeout_seconds": self.config.timeout_seconds,
            "max_findings_per_scan": self.config.max_findings_per_scan,
        }

    def enrich_scan_output(self, scan_output: Dict[str, object]) -> Dict[str, object]:
        findings = scan_output.get("findings", [])
        if not findings:
            return scan_output

        ranked = sorted(
            list(enumerate(findings)),
            key=lambda item: (
                SEVERITY_RANK.get(str(item[1].get("severity", "Info")), 0),
                int(item[1].get("severity_score", 0)),
            ),
            reverse=True,
        )

        budget = self.config.max_findings_per_scan
        processed = 0
        for idx, finding in ranked:
            if processed >= budget:
                finding["llm_status"] = "skipped_budget"
                continue

            cache_key = (
                str(finding.get("language", "")),
                str(finding.get("cwe_id", "")),
                str(finding.get("snippet", "")),
            )
            if cache_key in self._cache:
                llm_result = self._cache[cache_key]
            else:
                llm_result = self._recommend_finding(finding)
                self._cache[cache_key] = llm_result
            finding.update(llm_result)
            processed += 1

        return scan_output

    def _recommend_finding(self, finding: Dict[str, object]) -> Dict[str, object]:
        language = str(finding.get("language", "")).lower()
        cwe_id = str(finding.get("cwe_id", ""))
        cwe_name = str(finding.get("cwe_name", ""))
        severity = str(finding.get("severity", ""))
        code = str(finding.get("snippet", ""))
        rule_fix = str(finding.get("recommendation", ""))
        issue_title = str(finding.get("title", ""))
        source_path = str(finding.get("source_path", ""))

        if not code.strip():
            return {
                "llm_resolution": rule_fix,
                "llm_rationale": "No code snippet provided to LLM.",
                "llm_model": "",
                "llm_status": "no_snippet",
            }

        prompt = (
            "You are a secure code remediation assistant. Give a specific fix for the vulnerable code snippet. "
            "Return JSON only with keys: fix, rationale, checklist. "
            "Checklist must be 2-4 short bullet items in one string separated by '; '. "
            f"Language: {language}\n"
            f"Severity: {severity}\n"
            f"CWE: {cwe_id} ({cwe_name})\n"
            f"Issue title: {issue_title}\n"
            f"Source path: {source_path}\n"
            f"Rule-based recommendation: {rule_fix}\n"
            f"Code snippet:\n{code}\n"
            "Constraints: give concrete secure coding actions and mention safer APIs/patterns where applicable."
        )

        last_error = ""
        attempts: List[str] = []
        for model in self.config.models:
            response_payload, err = self._call_model(model=model, prompt=prompt)
            if err:
                attempts.append(f"{model}:{err}")
                last_error = err
                continue

            parsed = _parse_model_json(response_payload)
            if not parsed:
                attempts.append(f"{model}:invalid_or_empty_response")
                last_error = "invalid_or_empty_response"
                continue

            fix_text = str(parsed.get("fix", "")).strip()
            if len(fix_text) < 24:
                attempts.append(f"{model}:insufficient_fix_detail")
                last_error = "insufficient_fix_detail"
                continue

            rationale = str(parsed.get("rationale", "")).strip()
            checklist = str(parsed.get("checklist", "")).strip()
            merged = fix_text
            if checklist:
                merged = f"{fix_text} Checklist: {checklist}"

            return {
                "llm_resolution": merged,
                "llm_rationale": rationale,
                "llm_model": model,
                "llm_status": "ok",
            }

        fallback = rule_fix or "Apply strict validation, remove unsafe sink usage, and use secure APIs for this CWE."
        return {
            "llm_resolution": fallback,
            "llm_rationale": f"LLM fallback used after model errors: {last_error or 'unknown'} | attempts: {'; '.join(attempts[:6])}",
            "llm_model": "",
            "llm_status": "fallback",
        }

    def _call_model(self, model: str, prompt: str) -> Tuple[str, str]:
        body = {
            "model": model,
            "messages": [
                {"role": "system", "content": "Output strict JSON only."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
            "max_tokens": 260,
            "response_format": {"type": "json_object"},
        }

        request = urllib.request.Request(
            self.config.api_url,
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.config.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(request, timeout=self.config.timeout_seconds) as response:
                raw = response.read().decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as exc:
            status = int(getattr(exc, "code", 0))
            # Retry with next model for quotas/rate limits/model issues/transient server failures.
            if status in {400, 402, 403, 404, 408, 409, 413, 422, 429, 500, 502, 503, 504}:
                return "", f"http_{status}"
            if status == 401:
                return "", "invalid_api_key"
            return "", f"http_{status}"
        except (urllib.error.URLError, socket.timeout) as exc:
            return "", f"network_error:{exc}"

        try:
            payload = json.loads(raw)
            content = payload["choices"][0]["message"]["content"]
        except Exception:
            return "", "malformed_chat_completion_payload"

        return str(content or ""), ""


def build_remediator_from_env() -> Optional[GroqRemediator]:
    api_key = (os.getenv("GROQ_API_KEY") or "").strip()
    if not api_key:
        return None

    models_env = (os.getenv("GROQ_MODELS") or "").strip()
    if models_env:
        models = [part.strip() for part in models_env.split(",") if part.strip()]
    else:
        models = list(GROQ_DEFAULT_MODELS)

    if not models:
        return None

    timeout = _safe_int(os.getenv("GROQ_TIMEOUT_SECONDS"), LLM_TIMEOUT_SECONDS)
    max_findings = _safe_int(os.getenv("GROQ_MAX_FINDINGS_PER_SCAN"), LLM_MAX_FINDINGS_PER_SCAN)
    config = GroqRemediatorConfig(
        api_key=api_key,
        api_url=os.getenv("GROQ_API_URL", GROQ_API_URL),
        models=models,
        timeout_seconds=max(5, timeout),
        max_findings_per_scan=max(1, max_findings),
    )
    return GroqRemediator(config=config)


def run_llm_connectivity_test(remediator: GroqRemediator) -> Dict[str, object]:
    test_prompt = (
        "Return JSON only with keys fix, rationale, checklist. "
        "Provide a one-line secure fix for Python snippet: os.system(user_input)."
    )
    errors = []
    for model in remediator.config.models:
        content, err = remediator._call_model(model=model, prompt=test_prompt)
        if err:
            errors.append(f"{model}:{err}")
            continue
        parsed = _parse_model_json(content)
        if parsed and parsed.get("fix"):
            return {
                "ok": True,
                "model": model,
                "fix": parsed.get("fix", ""),
            }
        errors.append(f"{model}:invalid_response")
    return {"ok": False, "errors": errors}


def _safe_int(value: Optional[str], default: int) -> int:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return default


def _parse_model_json(text: str) -> Dict[str, str]:
    if not text:
        return {}

    stripped = text.strip()
    candidates = [stripped]
    match = JSON_RE.search(stripped)
    if match:
        candidates.append(match.group(0))

    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except Exception:
            continue
        if not isinstance(parsed, dict):
            continue
        return {
            "fix": str(parsed.get("fix", "")).strip(),
            "rationale": str(parsed.get("rationale", "")).strip(),
            "checklist": str(parsed.get("checklist", "")).strip(),
        }
    # Fallback: accept plain text as fix when JSON formatting is violated.
    if stripped:
        return {"fix": stripped[:450], "rationale": "", "checklist": ""}
    return {}
