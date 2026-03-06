import sqlite3
from datetime import datetime, timezone
from typing import Dict, List, Optional

from .config import DB_PATH


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                language TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                risk_score REAL NOT NULL,
                total_findings INTEGER NOT NULL,
                critical_count INTEGER NOT NULL,
                high_count INTEGER NOT NULL,
                medium_count INTEGER NOT NULL,
                low_count INTEGER NOT NULL,
                info_count INTEGER NOT NULL,
                files_scanned INTEGER NOT NULL DEFAULT 1
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                cwe_id TEXT NOT NULL,
                cwe_name TEXT NOT NULL,
                owasp_category TEXT NOT NULL,
                severity TEXT NOT NULL,
                severity_score INTEGER NOT NULL,
                language TEXT NOT NULL DEFAULT '',
                line_number INTEGER NOT NULL,
                column_number INTEGER NOT NULL,
                snippet TEXT NOT NULL,
                source_path TEXT NOT NULL DEFAULT '',
                recommendation TEXT NOT NULL,
                ml_resolution TEXT NOT NULL DEFAULT '',
                ml_confidence REAL NOT NULL DEFAULT 0,
                ml_reference TEXT NOT NULL DEFAULT '',
                ml_patch_excerpt TEXT NOT NULL DEFAULT '',
                llm_resolution TEXT NOT NULL DEFAULT '',
                llm_rationale TEXT NOT NULL DEFAULT '',
                llm_model TEXT NOT NULL DEFAULT '',
                llm_status TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL,
                confidence REAL NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            )
            """
        )
        # Backfill schema for existing local DBs created before ZIP support.
        scan_columns = {row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()}
        if "files_scanned" not in scan_columns:
            conn.execute("ALTER TABLE scans ADD COLUMN files_scanned INTEGER NOT NULL DEFAULT 1")

        finding_columns = {row["name"] for row in conn.execute("PRAGMA table_info(findings)").fetchall()}
        if "source_path" not in finding_columns:
            conn.execute("ALTER TABLE findings ADD COLUMN source_path TEXT NOT NULL DEFAULT ''")
        if "language" not in finding_columns:
            conn.execute("ALTER TABLE findings ADD COLUMN language TEXT NOT NULL DEFAULT ''")
        if "ml_resolution" not in finding_columns:
            conn.execute("ALTER TABLE findings ADD COLUMN ml_resolution TEXT NOT NULL DEFAULT ''")
        if "ml_confidence" not in finding_columns:
            conn.execute("ALTER TABLE findings ADD COLUMN ml_confidence REAL NOT NULL DEFAULT 0")
        if "ml_reference" not in finding_columns:
            conn.execute("ALTER TABLE findings ADD COLUMN ml_reference TEXT NOT NULL DEFAULT ''")
        if "ml_patch_excerpt" not in finding_columns:
            conn.execute("ALTER TABLE findings ADD COLUMN ml_patch_excerpt TEXT NOT NULL DEFAULT ''")
        if "llm_resolution" not in finding_columns:
            conn.execute("ALTER TABLE findings ADD COLUMN llm_resolution TEXT NOT NULL DEFAULT ''")
        if "llm_rationale" not in finding_columns:
            conn.execute("ALTER TABLE findings ADD COLUMN llm_rationale TEXT NOT NULL DEFAULT ''")
        if "llm_model" not in finding_columns:
            conn.execute("ALTER TABLE findings ADD COLUMN llm_model TEXT NOT NULL DEFAULT ''")
        if "llm_status" not in finding_columns:
            conn.execute("ALTER TABLE findings ADD COLUMN llm_status TEXT NOT NULL DEFAULT ''")


def save_scan(filename: str, language: str, scan_output: Dict[str, object]) -> int:
    summary = scan_output["summary"]
    severity = summary["severity"]

    with _connect() as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                filename, language, scanned_at, risk_score, total_findings,
                critical_count, high_count, medium_count, low_count, info_count, files_scanned
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                filename,
                language,
                datetime.now(timezone.utc).isoformat(),
                summary["risk_score"],
                summary["total_findings"],
                severity.get("Critical", 0),
                severity.get("High", 0),
                severity.get("Medium", 0),
                severity.get("Low", 0),
                severity.get("Info", 0),
                int(summary.get("files_scanned", 1)),
            ),
        )
        scan_id = int(cursor.lastrowid)

        findings = scan_output.get("findings", [])
        conn.executemany(
            """
            INSERT INTO findings (
                scan_id, rule_id, title, cwe_id, cwe_name, owasp_category, severity,
                severity_score, language, line_number, column_number, snippet, source_path, recommendation,
                ml_resolution, ml_confidence, ml_reference, ml_patch_excerpt,
                llm_resolution, llm_rationale, llm_model, llm_status,
                source, confidence
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    scan_id,
                    item["rule_id"],
                    item["title"],
                    item["cwe_id"],
                    item["cwe_name"],
                    item["owasp_category"],
                    item["severity"],
                    item["severity_score"],
                    item.get("language", language),
                    item["line_number"],
                    item["column_number"],
                    item["snippet"],
                    item.get("source_path", filename),
                    item["recommendation"],
                    item.get("ml_resolution", ""),
                    item.get("ml_confidence", 0),
                    item.get("ml_reference", ""),
                    item.get("ml_patch_excerpt", ""),
                    item.get("llm_resolution", ""),
                    item.get("llm_rationale", ""),
                    item.get("llm_model", ""),
                    item.get("llm_status", ""),
                    item["source"],
                    item["confidence"],
                )
                for item in findings
            ],
        )
    return scan_id


def list_scans(limit: int = 30) -> List[Dict[str, object]]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT id, filename, language, scanned_at, risk_score, total_findings,
                   critical_count, high_count, medium_count, low_count, info_count, files_scanned
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [dict(row) for row in rows]


def get_scan(scan_id: int) -> Optional[Dict[str, object]]:
    with _connect() as conn:
        scan_row = conn.execute(
            """
            SELECT id, filename, language, scanned_at, risk_score, total_findings,
                   critical_count, high_count, medium_count, low_count, info_count, files_scanned
            FROM scans
            WHERE id = ?
            """,
            (scan_id,),
        ).fetchone()
        if scan_row is None:
            return None

        finding_rows = conn.execute(
            """
            SELECT rule_id, title, cwe_id, cwe_name, owasp_category, severity,
                   severity_score, language, line_number, column_number, snippet, source_path,
                   recommendation, ml_resolution, ml_confidence, ml_reference, ml_patch_excerpt,
                   llm_resolution, llm_rationale, llm_model, llm_status,
                   source, confidence
            FROM findings
            WHERE scan_id = ?
            ORDER BY severity_score DESC, line_number ASC
            """,
            (scan_id,),
        ).fetchall()

    summary = {
        "total_findings": scan_row["total_findings"],
        "risk_score": scan_row["risk_score"],
        "severity": {
            "Critical": scan_row["critical_count"],
            "High": scan_row["high_count"],
            "Medium": scan_row["medium_count"],
            "Low": scan_row["low_count"],
            "Info": scan_row["info_count"],
        },
        "files_scanned": scan_row["files_scanned"],
        "filename": scan_row["filename"],
        "language": scan_row["language"],
    }

    cwe_counter = {}
    owasp_counter = {}
    findings = []
    for row in finding_rows:
        item = dict(row)
        findings.append(item)
        cwe = item["cwe_id"]
        cwe_counter[cwe] = cwe_counter.get(cwe, 0) + 1
        category = item["owasp_category"]
        owasp_counter[category] = owasp_counter.get(category, 0) + 1

    summary["top_cwe"] = sorted(cwe_counter.items(), key=lambda x: x[1], reverse=True)[:8]
    summary["top_owasp"] = sorted(owasp_counter.items(), key=lambda x: x[1], reverse=True)[:8]

    return {
        "scan_id": scan_row["id"],
        "filename": scan_row["filename"],
        "language": scan_row["language"],
        "scanned_at": scan_row["scanned_at"],
        "summary": summary,
        "findings": findings,
    }
