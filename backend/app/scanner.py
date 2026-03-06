import re
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List

from .config import MAX_FINDINGS_PER_SCAN
from .mappings import severity_score


@dataclass
class CompiledRule:
    id: str
    language: str
    title: str
    regex: re.Pattern
    cwe_id: str
    cwe_name: str
    severity: str
    owasp_category: str
    source: str
    confidence: float


def recommendation_for_cwe(cwe_id: str) -> str:
    if cwe_id in {"CWE-78", "CWE-77", "CWE-94"}:
        return "Avoid executing dynamic commands/code from untrusted input; use strict allowlists."
    if cwe_id in {"CWE-918"}:
        return "For outbound requests, use strict URL allowlists, block private/internal IP ranges, and disable unsafe redirects."
    if cwe_id in {"CWE-79", "CWE-80", "CWE-83"}:
        return "Apply context-aware output encoding and input validation to prevent script injection."
    if cwe_id in {"CWE-89", "CWE-90"}:
        return "Use parameterized queries/prepared statements and avoid string-concatenated queries."
    if cwe_id in {"CWE-611"}:
        return "Disable external entities/DTD processing in XML parsers and use secure parser defaults."
    if cwe_id in {"CWE-120", "CWE-121", "CWE-122", "CWE-787"}:
        return "Use bounded APIs and validate lengths before copy/write operations."
    if cwe_id in {"CWE-22", "CWE-23", "CWE-36", "CWE-73"}:
        return "Canonicalize paths and enforce restricted base directories before file access."
    if cwe_id in {"CWE-502"}:
        return "Never deserialize untrusted data without strict type and signature checks."
    return "Validate untrusted input and apply language-specific secure coding controls for this sink."


class ScannerEngine:
    def __init__(self, rules_payload: Dict[str, object]):
        self.rules_payload = rules_payload
        self.rules_by_language: Dict[str, List[CompiledRule]] = {}
        self._compile_rules()

    def _compile_rules(self) -> None:
        bucket: Dict[str, List[CompiledRule]] = {}
        for item in self.rules_payload.get("rules", []):
            try:
                compiled = re.compile(item["pattern"])
            except re.error:
                continue
            rule = CompiledRule(
                id=item["id"],
                language=item["language"],
                title=item["title"],
                regex=compiled,
                cwe_id=item["cwe_id"],
                cwe_name=item["cwe_name"],
                severity=item["severity"],
                owasp_category=item["owasp_category"],
                source=item["source"],
                confidence=float(item.get("confidence", 0.5)),
            )
            bucket.setdefault(rule.language, []).append(rule)
        self.rules_by_language = bucket

    def _build_summary(self, findings: List[Dict[str, object]], filename: str, language: str, files_scanned: int) -> Dict[str, object]:
        severity_counts = Counter()
        cwe_counts = Counter()
        owasp_counts = Counter()
        for finding in findings:
            severity_counts[finding["severity"]] += 1
            cwe_counts[finding["cwe_id"]] += 1
            owasp_counts[finding["owasp_category"]] += 1

        total = len(findings)
        weighted = sum(f["severity_score"] for f in findings)
        risk_score = round(weighted / total, 2) if total else 0

        return {
            "total_findings": total,
            "risk_score": risk_score,
            "files_scanned": files_scanned,
            "severity": {
                "Critical": severity_counts.get("Critical", 0),
                "High": severity_counts.get("High", 0),
                "Medium": severity_counts.get("Medium", 0),
                "Low": severity_counts.get("Low", 0),
                "Info": severity_counts.get("Info", 0),
            },
            "top_cwe": cwe_counts.most_common(8),
            "top_owasp": owasp_counts.most_common(8),
            "filename": filename,
            "language": language,
        }

    def scan(self, content: str, language: str, filename: str, source_path: str | None = None) -> Dict[str, object]:
        findings: List[Dict[str, object]] = []
        seen = set()
        language_rules = self.rules_by_language.get(language, [])
        lines = content.splitlines()
        path_value = source_path or filename

        for line_number, raw_line in enumerate(lines, start=1):
            if len(findings) >= MAX_FINDINGS_PER_SCAN:
                break
            line = raw_line.strip()
            if not line:
                continue

            for rule in language_rules:
                if len(findings) >= MAX_FINDINGS_PER_SCAN:
                    break
                for match in rule.regex.finditer(raw_line):
                    key = (line_number, rule.id, match.start())
                    if key in seen:
                        continue
                    seen.add(key)

                    findings.append(
                        {
                            "rule_id": rule.id,
                            "title": rule.title,
                            "cwe_id": rule.cwe_id,
                            "cwe_name": rule.cwe_name,
                            "owasp_category": rule.owasp_category,
                            "severity": rule.severity,
                            "severity_score": severity_score(rule.severity),
                            "language": language,
                            "line_number": line_number,
                            "column_number": match.start() + 1,
                            "snippet": raw_line[:300],
                            "source_path": path_value,
                            "recommendation": recommendation_for_cwe(rule.cwe_id),
                            "source": rule.source,
                            "confidence": round(rule.confidence, 2),
                        }
                    )

        summary = self._build_summary(findings=findings, filename=filename, language=language, files_scanned=1)
        return {"summary": summary, "findings": findings}

    def scan_many(self, sources: List[Dict[str, str]], archive_name: str) -> Dict[str, object]:
        all_findings: List[Dict[str, object]] = []
        languages = set()
        for source in sources:
            content = source["content"]
            language = source["language"]
            source_path = source["source_path"]
            languages.add(language)
            result = self.scan(content=content, language=language, filename=archive_name, source_path=source_path)
            all_findings.extend(result["findings"])

        all_findings.sort(key=lambda item: (item["severity_score"], item["source_path"], item["line_number"]), reverse=True)
        if len(all_findings) > MAX_FINDINGS_PER_SCAN:
            all_findings = all_findings[:MAX_FINDINGS_PER_SCAN]

        language_label = "mixed" if len(languages) > 1 else (next(iter(languages)) if languages else "unknown")
        summary = self._build_summary(
            findings=all_findings,
            filename=archive_name,
            language=language_label,
            files_scanned=len(sources),
        )
        return {"summary": summary, "findings": all_findings}
