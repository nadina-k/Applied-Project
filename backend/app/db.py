import hashlib
import hmac
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from .config import DB_PATH

ROLE_USER = "user"
ROLE_ADMIN = "admin"
ROLE_SUPERADMIN = "superadmin"
VALID_ROLES = {ROLE_USER, ROLE_ADMIN, ROLE_SUPERADMIN}

SUPERADMIN_USERNAME = "Nadinak"
SUPERADMIN_PASSWORD = "Nadina"

PASSWORD_HASH_ITERATIONS = 120_000
SESSION_TTL_DAYS = 7
USERNAME_REGEX = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_now_iso() -> str:
    return _utc_now().isoformat()


def _parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _hash_password(password: str, *, salt: Optional[bytes] = None) -> str:
    local_salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), local_salt, PASSWORD_HASH_ITERATIONS)
    return f"pbkdf2_sha256${PASSWORD_HASH_ITERATIONS}${local_salt.hex()}${digest.hex()}"


def _verify_password(password: str, hashed_value: str) -> bool:
    try:
        algo, iterations_raw, salt_hex, digest_hex = hashed_value.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iterations_raw)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except (ValueError, TypeError):
        return False

    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(candidate, expected)


def _clean_username(username: str) -> str:
    cleaned = (username or "").strip()
    if not USERNAME_REGEX.fullmatch(cleaned):
        raise ValueError("Username must be 3-32 chars and use letters, numbers, _, -, or .")
    return cleaned


def _validate_password(password: str) -> str:
    cleaned = (password or "").strip()
    if len(cleaned) < 4:
        raise ValueError("Password must be at least 4 characters.")
    return cleaned


def _normalize_role(role: str) -> str:
    normalized = (role or ROLE_USER).strip().lower()
    if normalized not in VALID_ROLES:
        raise ValueError("Invalid role.")
    return normalized


def _user_row_to_dict(row: sqlite3.Row) -> Dict[str, object]:
    payload = {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "created_at": row["created_at"],
    }
    if "scan_count" in row.keys():
        payload["scan_count"] = row["scan_count"]
    return payload


def _ensure_superadmin(conn: sqlite3.Connection) -> int:
    admin_row = conn.execute(
        "SELECT id FROM users WHERE username = ?",
        (SUPERADMIN_USERNAME,),
    ).fetchone()

    hashed_password = _hash_password(SUPERADMIN_PASSWORD)
    if admin_row is None:
        cursor = conn.execute(
            """
            INSERT INTO users (username, password_hash, role, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (SUPERADMIN_USERNAME, hashed_password, ROLE_SUPERADMIN, _utc_now_iso()),
        )
        return int(cursor.lastrowid)

    admin_id = int(admin_row["id"])
    conn.execute(
        """
        UPDATE users
        SET role = ?, password_hash = ?
        WHERE id = ?
        """,
        (ROLE_SUPERADMIN, hashed_password, admin_id),
    )
    return admin_id


def init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )

        superadmin_id = _ensure_superadmin(conn)

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL DEFAULT 1,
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
                files_scanned INTEGER NOT NULL DEFAULT 1,
                FOREIGN KEY(user_id) REFERENCES users(id)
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
                llm_confidence REAL NOT NULL DEFAULT 0,
                llm_reference TEXT NOT NULL DEFAULT '',
                llm_patch_excerpt TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL,
                confidence REAL NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            )
            """
        )

        scan_columns = {row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()}
        if "files_scanned" not in scan_columns:
            conn.execute("ALTER TABLE scans ADD COLUMN files_scanned INTEGER NOT NULL DEFAULT 1")
        if "user_id" not in scan_columns:
            conn.execute(f"ALTER TABLE scans ADD COLUMN user_id INTEGER NOT NULL DEFAULT {superadmin_id}")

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
        if "llm_confidence" not in finding_columns:
            conn.execute("ALTER TABLE findings ADD COLUMN llm_confidence REAL NOT NULL DEFAULT 0")
        if "llm_reference" not in finding_columns:
            conn.execute("ALTER TABLE findings ADD COLUMN llm_reference TEXT NOT NULL DEFAULT ''")
        if "llm_patch_excerpt" not in finding_columns:
            conn.execute("ALTER TABLE findings ADD COLUMN llm_patch_excerpt TEXT NOT NULL DEFAULT ''")
        conn.execute(
            """
            UPDATE findings
            SET llm_resolution = '', llm_confidence = 0, llm_reference = '', llm_patch_excerpt = ''
            WHERE llm_resolution LIKE 'LLM fix unavailable%'
            """
        )

        conn.execute(
            """
            UPDATE scans
            SET user_id = ?
            WHERE user_id IS NULL
               OR user_id = 0
               OR user_id NOT IN (SELECT id FROM users)
            """,
            (superadmin_id,),
        )


def create_user(username: str, password: str, role: str = ROLE_USER) -> Dict[str, object]:
    clean_username = _clean_username(username)
    clean_password = _validate_password(password)
    normalized_role = _normalize_role(role)

    with _connect() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE lower(username) = lower(?)",
            (clean_username,),
        ).fetchone()
        if existing is not None:
            raise ValueError("Username already exists.")

        cursor = conn.execute(
            """
            INSERT INTO users (username, password_hash, role, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (clean_username, _hash_password(clean_password), normalized_role, _utc_now_iso()),
        )
        user_id = int(cursor.lastrowid)

        row = conn.execute(
            "SELECT id, username, role, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        return _user_row_to_dict(row)


def get_user_by_id(user_id: int) -> Optional[Dict[str, object]]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT id, username, role, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    if row is None:
        return None
    return _user_row_to_dict(row)


def authenticate_user(username: str, password: str) -> Optional[Dict[str, object]]:
    clean_username = (username or "").strip()
    if not clean_username:
        return None

    with _connect() as conn:
        row = conn.execute(
            """
            SELECT id, username, role, created_at, password_hash
            FROM users
            WHERE username = ?
            """,
            (clean_username,),
        ).fetchone()

    if row is None:
        return None
    if not _verify_password(password or "", row["password_hash"]):
        return None

    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "created_at": row["created_at"],
    }


def create_session(user_id: int) -> str:
    token = secrets.token_urlsafe(36)
    created_at = _utc_now()
    expires_at = created_at + timedelta(days=SESSION_TTL_DAYS)

    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO sessions (user_id, token, created_at, expires_at)
            VALUES (?, ?, ?, ?)
            """,
            (user_id, token, created_at.isoformat(), expires_at.isoformat()),
        )
    return token


def delete_session(token: str) -> None:
    if not token:
        return
    with _connect() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))


def get_user_by_session(token: str) -> Optional[Dict[str, object]]:
    if not token:
        return None

    with _connect() as conn:
        row = conn.execute(
            """
            SELECT users.id, users.username, users.role, users.created_at, sessions.expires_at
            FROM sessions
            JOIN users ON users.id = sessions.user_id
            WHERE sessions.token = ?
            """,
            (token,),
        ).fetchone()

        if row is None:
            return None

        try:
            expires_at = _parse_iso(row["expires_at"])
        except ValueError:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            return None

        if expires_at <= _utc_now():
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            return None

        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (_utc_now_iso(),))

    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "created_at": row["created_at"],
    }


def list_users() -> List[Dict[str, object]]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT users.id, users.username, users.role, users.created_at,
                   COUNT(scans.id) AS scan_count
            FROM users
            LEFT JOIN scans ON scans.user_id = users.id
            GROUP BY users.id, users.username, users.role, users.created_at
            ORDER BY users.username ASC
            """
        ).fetchall()

    return [_user_row_to_dict(row) for row in rows]


def update_user_role(user_id: int, role: str) -> Optional[Dict[str, object]]:
    normalized_role = _normalize_role(role)
    with _connect() as conn:
        conn.execute(
            "UPDATE users SET role = ? WHERE id = ?",
            (normalized_role, user_id),
        )
        row = conn.execute(
            "SELECT id, username, role, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()

    if row is None:
        return None
    return _user_row_to_dict(row)


def delete_user_and_data(user_id: int) -> None:
    with _connect() as conn:
        conn.execute("DELETE FROM findings WHERE scan_id IN (SELECT id FROM scans WHERE user_id = ?)", (user_id,))
        conn.execute("DELETE FROM scans WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))


def save_scan(user_id: int, filename: str, language: str, scan_output: Dict[str, object]) -> int:
    summary = scan_output["summary"]
    severity = summary["severity"]

    with _connect() as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                user_id, filename, language, scanned_at, risk_score, total_findings,
                critical_count, high_count, medium_count, low_count, info_count, files_scanned
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                filename,
                language,
                _utc_now_iso(),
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
                llm_resolution, llm_confidence, llm_reference, llm_patch_excerpt, source, confidence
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
                    item.get("llm_confidence", 0),
                    item.get("llm_reference", ""),
                    item.get("llm_patch_excerpt", ""),
                    item["source"],
                    item["confidence"],
                )
                for item in findings
            ],
        )
    return scan_id


def list_scans(
    requester_user_id: int,
    *,
    limit: int = 30,
    include_all: bool = False,
    target_user_id: Optional[int] = None,
) -> List[Dict[str, object]]:
    query = """
        SELECT scans.id, scans.user_id, users.username AS owner_username,
               scans.filename, scans.language, scans.scanned_at, scans.risk_score, scans.total_findings,
               scans.critical_count, scans.high_count, scans.medium_count,
               scans.low_count, scans.info_count, scans.files_scanned
        FROM scans
        JOIN users ON users.id = scans.user_id
    """
    params: List[object] = []

    if include_all:
        if target_user_id is not None:
            query += " WHERE scans.user_id = ?"
            params.append(target_user_id)
    else:
        query += " WHERE scans.user_id = ?"
        params.append(requester_user_id)

    query += " ORDER BY scans.id DESC LIMIT ?"
    params.append(limit)

    with _connect() as conn:
        rows = conn.execute(query, params).fetchall()

    return [dict(row) for row in rows]


def get_scan(scan_id: int, *, requester_user_id: int, include_all: bool = False) -> Optional[Dict[str, object]]:
    with _connect() as conn:
        if include_all:
            scan_row = conn.execute(
                """
                SELECT scans.id, scans.user_id, users.username AS owner_username,
                       scans.filename, scans.language, scans.scanned_at, scans.risk_score, scans.total_findings,
                       scans.critical_count, scans.high_count, scans.medium_count,
                       scans.low_count, scans.info_count, scans.files_scanned
                FROM scans
                JOIN users ON users.id = scans.user_id
                WHERE scans.id = ?
                """,
                (scan_id,),
            ).fetchone()
        else:
            scan_row = conn.execute(
                """
                SELECT scans.id, scans.user_id, users.username AS owner_username,
                       scans.filename, scans.language, scans.scanned_at, scans.risk_score, scans.total_findings,
                       scans.critical_count, scans.high_count, scans.medium_count,
                       scans.low_count, scans.info_count, scans.files_scanned
                FROM scans
                JOIN users ON users.id = scans.user_id
                WHERE scans.id = ? AND scans.user_id = ?
                """,
                (scan_id, requester_user_id),
            ).fetchone()

        if scan_row is None:
            return None

        finding_rows = conn.execute(
            """
            SELECT id AS finding_id, rule_id, title, cwe_id, cwe_name, owasp_category, severity,
                   severity_score, language, line_number, column_number, snippet, source_path,
                   recommendation, ml_resolution, ml_confidence, ml_reference, ml_patch_excerpt,
                   llm_resolution, llm_confidence, llm_reference, llm_patch_excerpt, source, confidence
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
        "owner_id": scan_row["user_id"],
        "owner_username": scan_row["owner_username"],
        "filename": scan_row["filename"],
        "language": scan_row["language"],
        "scanned_at": scan_row["scanned_at"],
        "summary": summary,
        "findings": findings,
    }


def get_finding(
    scan_id: int,
    finding_id: int,
    *,
    requester_user_id: int,
    include_all: bool = False,
) -> Optional[Dict[str, object]]:
    with _connect() as conn:
        if include_all:
            scan_row = conn.execute(
                """
                SELECT scans.id, scans.user_id, scans.filename, scans.language, scans.scanned_at,
                       users.username AS owner_username
                FROM scans
                JOIN users ON users.id = scans.user_id
                WHERE scans.id = ?
                """,
                (scan_id,),
            ).fetchone()
        else:
            scan_row = conn.execute(
                """
                SELECT scans.id, scans.user_id, scans.filename, scans.language, scans.scanned_at,
                       users.username AS owner_username
                FROM scans
                JOIN users ON users.id = scans.user_id
                WHERE scans.id = ? AND scans.user_id = ?
                """,
                (scan_id, requester_user_id),
            ).fetchone()

        if scan_row is None:
            return None

        finding_row = conn.execute(
            """
            SELECT id AS finding_id, rule_id, title, cwe_id, cwe_name, owasp_category, severity,
                   severity_score, language, line_number, column_number, snippet, source_path,
                   recommendation, ml_resolution, ml_confidence, ml_reference, ml_patch_excerpt,
                   llm_resolution, llm_confidence, llm_reference, llm_patch_excerpt, source, confidence
            FROM findings
            WHERE scan_id = ? AND id = ?
            """,
            (scan_id, finding_id),
        ).fetchone()

        if finding_row is None:
            return None

    return {
        "scan": {
            "scan_id": scan_row["id"],
            "owner_id": scan_row["user_id"],
            "owner_username": scan_row["owner_username"],
            "filename": scan_row["filename"],
            "language": scan_row["language"],
            "scanned_at": scan_row["scanned_at"],
        },
        "finding": dict(finding_row),
    }


def update_finding_llm_fix(
    scan_id: int,
    finding_id: int,
    *,
    llm_resolution: str,
    llm_confidence: float,
    llm_reference: str,
    llm_patch_excerpt: str,
    requester_user_id: int,
    include_all: bool = False,
) -> bool:
    with _connect() as conn:
        if include_all:
            scan_row = conn.execute("SELECT id FROM scans WHERE id = ?", (scan_id,)).fetchone()
        else:
            scan_row = conn.execute(
                "SELECT id FROM scans WHERE id = ? AND user_id = ?",
                (scan_id, requester_user_id),
            ).fetchone()

        if scan_row is None:
            return False

        finding_row = conn.execute(
            "SELECT id FROM findings WHERE scan_id = ? AND id = ?",
            (scan_id, finding_id),
        ).fetchone()
        if finding_row is None:
            return False

        conn.execute(
            """
            UPDATE findings
            SET llm_resolution = ?, llm_confidence = ?, llm_reference = ?, llm_patch_excerpt = ?
            WHERE scan_id = ? AND id = ?
            """,
            (
                llm_resolution,
                float(llm_confidence),
                llm_reference,
                llm_patch_excerpt,
                scan_id,
                finding_id,
            ),
        )
    return True
