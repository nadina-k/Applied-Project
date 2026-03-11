import json
import socket
import ssl
from typing import Dict
from urllib import error, request

from .config import (
    NVIDIA_API_BASE_URL,
    NVIDIA_API_KEY,
    NVIDIA_LLM_ENABLED,
    NVIDIA_MAX_TOKENS,
    NVIDIA_MODEL,
    NVIDIA_TEMPERATURE,
    NVIDIA_TLS_ALLOW_INSECURE_FALLBACK,
    NVIDIA_TLS_VERIFY,
    NVIDIA_TIMEOUT_SECONDS,
    NVIDIA_TOP_P,
)

try:
    import certifi
except Exception:  # pragma: no cover - optional dependency
    certifi = None


class NvidiaLLMResolver:
    def __init__(
        self,
        *,
        enabled: bool = NVIDIA_LLM_ENABLED,
        base_url: str = NVIDIA_API_BASE_URL,
        api_key: str = NVIDIA_API_KEY,
        model: str = NVIDIA_MODEL,
        timeout_seconds: float = NVIDIA_TIMEOUT_SECONDS,
        temperature: float = NVIDIA_TEMPERATURE,
        top_p: float = NVIDIA_TOP_P,
        max_tokens: int = NVIDIA_MAX_TOKENS,
        tls_verify: bool = NVIDIA_TLS_VERIFY,
        tls_allow_insecure_fallback: bool = NVIDIA_TLS_ALLOW_INSECURE_FALLBACK,
    ):
        self.enabled = enabled
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key.strip()
        self.model = model.strip()
        self.timeout_seconds = timeout_seconds
        self.temperature = temperature
        self.top_p = top_p
        self.max_tokens = max_tokens
        self.tls_verify = tls_verify
        self.tls_allow_insecure_fallback = tls_allow_insecure_fallback
        self._available = False
        self._status_message = "disabled"
        self._tls_source = "default"
        self._ssl_context = self._build_ssl_context(verify=tls_verify)

    @property
    def metadata(self) -> Dict[str, object]:
        return {
            "enabled": self.enabled,
            "available": self._available,
            "base_url": self.base_url,
            "model": self.model,
            "timeout_seconds": self.timeout_seconds,
            "temperature": self.temperature,
            "top_p": self.top_p,
            "max_tokens": self.max_tokens,
            "tls_verify": self.tls_verify,
            "tls_source": self._tls_source,
            "tls_allow_insecure_fallback": self.tls_allow_insecure_fallback,
            "status": self._status_message,
        }

    def initialize(self) -> None:
        if not self.enabled:
            self._available = False
            self._status_message = "disabled"
            return

        if not self.api_key:
            self._available = False
            self._status_message = "missing NVIDIA_API_KEY"
            return

        if not self.model:
            self._available = False
            self._status_message = "missing NVIDIA_MODEL"
            return

        try:
            models_resp = self._request_json("GET", "/models")
        except Exception as exc:
            self._available = False
            self._status_message = f"unreachable: {exc}"
            return

        visible_models = set()
        if isinstance(models_resp, dict):
            data_items = models_resp.get("data")
            if isinstance(data_items, list):
                for item in data_items:
                    if isinstance(item, dict):
                        model_id = item.get("id")
                        if isinstance(model_id, str) and model_id.strip():
                            visible_models.add(model_id.strip())

        self._available = True
        if visible_models and self.model not in visible_models:
            self._status_message = f"ready (model '{self.model}' not in /models list)"
        else:
            self._status_message = "ready"

    def generate_finding_fix(self, finding: Dict[str, object], scan: Dict[str, object]) -> Dict[str, object]:
        if not self.enabled or not self._available:
            raise RuntimeError("NVIDIA LLM is not configured.")

        prompt = _build_prompt(finding, scan)
        payload = {
            "model": self.model,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a secure coding assistant. "
                        "Provide practical, code-specific remediation with concise steps."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": self.temperature,
            "top_p": self.top_p,
            "max_tokens": self.max_tokens,
            "stream": False,
        }

        try:
            data = self._request_json("POST", "/chat/completions", payload)
        except RuntimeError as exc:
            if "timed out" not in str(exc).lower():
                raise
            retry_max_tokens = min(self.max_tokens, 320)
            if retry_max_tokens >= self.max_tokens:
                raise
            self._status_message = (
                f"generation timed out after {self.timeout_seconds:.0f}s; retrying with max_tokens={retry_max_tokens}"
            )
            retry_payload = dict(payload)
            retry_payload["max_tokens"] = retry_max_tokens
            data = self._request_json("POST", "/chat/completions", retry_payload)

        text = _extract_message_content(data)
        if not text:
            self._status_message = "ready (empty completion)"
            raise RuntimeError("NVIDIA API returned empty completion.")

        normalized = _normalize_output(text)
        self._status_message = "ready (completion generated)"
        return {
            "llm_resolution": normalized,
            "llm_confidence": 0.93,
            "llm_reference": f"nvidia:{self.model}",
            "llm_patch_excerpt": "",
        }

    def _request_json(self, method: str, path: str, payload: Dict[str, object] | None = None) -> Dict[str, object]:
        url = f"{self.base_url}{path}"
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
        req = request.Request(
            url=url,
            method=method,
            data=body,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
        )
        if payload is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with request.urlopen(req, timeout=self.timeout_seconds, context=self._ssl_context) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
        except ssl.SSLCertVerificationError as exc:
            if self.tls_verify and self.tls_allow_insecure_fallback:
                self._ssl_context = self._build_ssl_context(verify=False)
                self._status_message = "tls-verify-failed; retrying without certificate verification"
                with request.urlopen(req, timeout=self.timeout_seconds, context=self._ssl_context) as resp:
                    raw = resp.read().decode("utf-8", errors="ignore")
            else:
                raise RuntimeError(f"NVIDIA TLS verification failed: {exc}") from exc
        except ssl.SSLError as exc:
            raise RuntimeError(f"NVIDIA TLS handshake failed: {exc}") from exc
        except socket.timeout as exc:
            raise RuntimeError(f"NVIDIA API timed out after {self.timeout_seconds:.0f}s.") from exc
        except TimeoutError as exc:
            raise RuntimeError(f"NVIDIA API timed out after {self.timeout_seconds:.0f}s.") from exc
        except error.HTTPError as exc:
            body_text = exc.read().decode("utf-8", errors="ignore")
            raise RuntimeError(f"NVIDIA API HTTP {exc.code}: {body_text}") from exc
        except error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise RuntimeError(f"NVIDIA API timed out after {self.timeout_seconds:.0f}s.") from exc
            raise RuntimeError(f"NVIDIA API connection failed: {exc.reason}") from exc
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError("Invalid JSON from NVIDIA API.") from exc
        if not isinstance(parsed, dict):
            raise RuntimeError("Unexpected NVIDIA API response shape.")
        return parsed

    def _build_ssl_context(self, *, verify: bool) -> ssl.SSLContext:
        if not verify:
            self._tls_source = "insecure"
            return ssl._create_unverified_context()
        if certifi is not None:
            self._tls_source = "certifi"
            return ssl.create_default_context(cafile=certifi.where())
        self._tls_source = "system"
        return ssl.create_default_context()


def _build_prompt(finding: Dict[str, object], scan: Dict[str, object]) -> str:
    return (
        "Generate a code-specific fix for this vulnerability.\n"
        "Keep response concise (6-10 lines).\n"
        "Include: root cause, safe replacement strategy, and a patch-like example.\n"
        "Do not use markdown fences.\n\n"
        f"Project file: {scan.get('filename', '')}\n"
        f"Language: {finding.get('language', scan.get('language', ''))}\n"
        f"Vulnerability title: {finding.get('title', '')}\n"
        f"CWE: {finding.get('cwe_id', '')} ({finding.get('cwe_name', '')})\n"
        f"OWASP: {finding.get('owasp_category', '')}\n"
        f"Severity: {finding.get('severity', '')}\n"
        f"Location: line {finding.get('line_number', '')}, column {finding.get('column_number', '')}\n"
        f"Rule recommendation: {finding.get('recommendation', '')}\n"
        f"Vulnerable snippet: {finding.get('snippet', '')}\n"
    )


def _extract_message_content(data: Dict[str, object]) -> str:
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        return ""

    first = choices[0]
    if not isinstance(first, dict):
        return ""
    message = first.get("message")
    if not isinstance(message, dict):
        return ""

    content = message.get("content")
    if isinstance(content, str):
        return content.strip()

    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict):
                text = item.get("text")
                if isinstance(text, str) and text.strip():
                    parts.append(text.strip())
        return "\n".join(parts).strip()

    return ""


def _normalize_output(text: str) -> str:
    cleaned = text.replace("```python", " ").replace("```", " ").replace("\r", " ")
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > 1200:
        return f"{cleaned[:1197]}..."
    return cleaned
