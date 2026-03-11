import io
import posixpath
import zipfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from .config import (
    EXTENSION_TO_LANGUAGE,
    MAX_UPLOAD_SIZE_BYTES,
    MAX_ZIP_FILES,
    MAX_ZIP_MEMBER_SIZE_BYTES,
    MAX_ZIP_UPLOAD_SIZE_BYTES,
    SUPPORTED_LANGUAGES,
)
from .dataset_rules import load_or_generate_rules
from .db import (
    ROLE_ADMIN,
    ROLE_SUPERADMIN,
    ROLE_USER,
    authenticate_user,
    create_session,
    create_user,
    delete_session,
    delete_user_and_data,
    get_finding,
    get_scan,
    get_user_by_id,
    get_user_by_session,
    init_db,
    list_scans,
    list_users,
    save_scan,
    update_finding_llm_fix,
    update_user_role,
)
from .nvidia_llm import NvidiaLLMResolver
from .pdf_report import build_pdf_report
from .remediation_ml import load_or_train_model
from .scanner import ScannerEngine

SESSION_COOKIE = "sast_session"
SESSION_COOKIE_MAX_AGE = 60 * 60 * 24 * 7

app_state = {
    "scanner": None,
    "catalog": None,
    "recommender": None,
    "ml_meta": None,
    "nvidia_llm": None,
    "nvidia_llm_meta": {},
}


class AuthPayload(BaseModel):
    username: str
    password: str


class CreateUserPayload(BaseModel):
    username: str
    password: str
    role: str = ROLE_USER


class UpdateRolePayload(BaseModel):
    role: str


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    catalog = load_or_generate_rules(force=False)
    app_state["catalog"] = catalog
    app_state["scanner"] = ScannerEngine(catalog)
    try:
        recommender = load_or_train_model(force_retrain=False)
        app_state["recommender"] = recommender
        app_state["ml_meta"] = recommender.metadata
    except Exception:
        app_state["recommender"] = None
        app_state["ml_meta"] = {"status": "unavailable"}

    nvidia_llm = NvidiaLLMResolver()
    try:
        nvidia_llm.initialize()
    except Exception as exc:
        app_state["nvidia_llm"] = None
        app_state["nvidia_llm_meta"] = {
            "enabled": True,
            "available": False,
            "status": f"error: {exc}",
        }
    else:
        app_state["nvidia_llm"] = nvidia_llm
        app_state["nvidia_llm_meta"] = nvidia_llm.metadata
    yield


app = FastAPI(title="Lightweight SAST Dashboard", lifespan=lifespan)

BASE_DIR = Path(__file__).resolve().parent
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def _user_public(user: dict[str, object]) -> dict[str, object]:
    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "created_at": user.get("created_at"),
    }


def _set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        secure=False,
        samesite="lax",
        max_age=SESSION_COOKIE_MAX_AGE,
        path="/",
    )


def _clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE, path="/")


def _require_user(request: Request) -> dict[str, object]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="Please sign in first.")

    user = get_user_by_session(token)
    if user is None:
        raise HTTPException(status_code=401, detail="Session expired. Please sign in again.")
    return user


def _require_admin(current_user: dict[str, object] = Depends(_require_user)) -> dict[str, object]:
    role = current_user.get("role")
    if role not in {ROLE_ADMIN, ROLE_SUPERADMIN}:
        raise HTTPException(status_code=403, detail="Admin access required.")
    return current_user


def _get_available_nvidia_llm() -> NvidiaLLMResolver | None:
    resolver = app_state.get("nvidia_llm")
    if isinstance(resolver, NvidiaLLMResolver):
        metadata = resolver.metadata
        if metadata.get("available"):
            app_state["nvidia_llm_meta"] = metadata
            return resolver

    fresh = NvidiaLLMResolver()
    try:
        fresh.initialize()
    except Exception as exc:
        app_state["nvidia_llm"] = None
        app_state["nvidia_llm_meta"] = {"enabled": True, "available": False, "status": f"error: {exc}"}
        return None

    app_state["nvidia_llm"] = fresh
    app_state["nvidia_llm_meta"] = fresh.metadata
    if not fresh.metadata.get("available"):
        return None
    return fresh


def infer_language(filename: str, language: Optional[str]) -> str:
    if language:
        normalized = language.strip().lower()
        if normalized in SUPPORTED_LANGUAGES:
            return normalized

    ext = Path(filename).suffix.lower()
    detected = EXTENSION_TO_LANGUAGE.get(ext)
    if detected:
        return detected
    raise HTTPException(
        status_code=400,
        detail="Unsupported file type. Use .py, .java, .cpp/.c/.h files, or upload a .zip archive.",
    )


def _zip_sources(data: bytes) -> list[dict[str, str]]:
    sources: list[dict[str, str]] = []
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise HTTPException(status_code=400, detail="Invalid ZIP archive.") from exc

    for info in archive.infolist():
        if info.is_dir():
            continue
        if len(sources) >= MAX_ZIP_FILES:
            break
        if info.file_size > MAX_ZIP_MEMBER_SIZE_BYTES:
            continue

        normalized = posixpath.normpath(info.filename).lstrip("/")
        if normalized.startswith(".."):
            continue
        ext = Path(normalized).suffix.lower()
        if ext not in EXTENSION_TO_LANGUAGE:
            continue

        language = EXTENSION_TO_LANGUAGE[ext]
        with archive.open(info) as file_handle:
            content_bytes = file_handle.read()
        content = content_bytes.decode("utf-8", errors="ignore")
        if not content.strip():
            continue

        sources.append(
            {
                "source_path": normalized,
                "language": language,
                "content": content,
            }
        )

    return sources


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    catalog = app_state.get("catalog") or {}
    return templates.TemplateResponse(
        name="index.html",
        request=request,
        context={
            "rule_count": catalog.get("rule_count", 0),
            "cwe_count": len(catalog.get("cwe_catalog", {})),
        },
    )


@app.get("/finding", response_class=HTMLResponse)
async def finding_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(name="finding.html", request=request, context={})


@app.get("/api/health")
async def health() -> JSONResponse:
    scanner_ready = app_state.get("scanner") is not None
    return JSONResponse({"ok": scanner_ready})


@app.get("/api/catalog")
async def catalog_summary() -> JSONResponse:
    catalog = app_state.get("catalog") or {}
    return JSONResponse(
        {
            "rule_count": catalog.get("rule_count", 0),
            "cwe_count": len(catalog.get("cwe_catalog", {})),
            "generated_at": catalog.get("generated_at"),
        }
    )


def _signup_response(payload: AuthPayload) -> JSONResponse:
    try:
        user = create_user(payload.username, payload.password, role=ROLE_USER)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    token = create_session(int(user["id"]))
    response = JSONResponse({"ok": True, "user": _user_public(user)})
    _set_session_cookie(response, token)
    return response


def _login_response(payload: AuthPayload) -> JSONResponse:
    user = authenticate_user(payload.username, payload.password)
    if user is None:
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    token = create_session(int(user["id"]))
    response = JSONResponse({"ok": True, "user": _user_public(user)})
    _set_session_cookie(response, token)
    return response


@app.post("/api/auth/signup")
async def signup(payload: AuthPayload) -> JSONResponse:
    return _signup_response(payload)


@app.post("/api/signup")
async def signup_compat(payload: AuthPayload) -> JSONResponse:
    return _signup_response(payload)


@app.post("/api/auth/login")
async def login(payload: AuthPayload) -> JSONResponse:
    return _login_response(payload)


@app.post("/api/login")
async def login_compat(payload: AuthPayload) -> JSONResponse:
    return _login_response(payload)


@app.post("/api/auth/logout")
async def logout(request: Request) -> JSONResponse:
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        delete_session(token)
    response = JSONResponse({"ok": True})
    _clear_session_cookie(response)
    return response


@app.post("/api/logout")
async def logout_compat(request: Request) -> JSONResponse:
    return await logout(request)


@app.get("/api/auth/me")
async def auth_me(current_user: dict[str, object] = Depends(_require_user)) -> JSONResponse:
    return JSONResponse({"ok": True, "user": _user_public(current_user)})


@app.get("/api/me")
async def auth_me_compat(current_user: dict[str, object] = Depends(_require_user)) -> JSONResponse:
    return JSONResponse({"ok": True, "user": _user_public(current_user)})


@app.get("/api/admin/users")
async def admin_users(current_user: dict[str, object] = Depends(_require_admin)) -> JSONResponse:
    users = list_users()
    if current_user["role"] == ROLE_ADMIN:
        users = [item for item in users if item["role"] == ROLE_USER or item["id"] == current_user["id"]]
    return JSONResponse({"items": users})


@app.post("/api/admin/users")
async def admin_create_user(payload: CreateUserPayload, current_user: dict[str, object] = Depends(_require_admin)) -> JSONResponse:
    requested_role = (payload.role or ROLE_USER).strip().lower()
    if current_user["role"] == ROLE_ADMIN and requested_role != ROLE_USER:
        raise HTTPException(status_code=403, detail="Admins can only create standard users.")

    if requested_role == ROLE_SUPERADMIN:
        raise HTTPException(status_code=403, detail="Cannot create additional superadmin accounts.")

    try:
        user = create_user(payload.username, payload.password, role=requested_role)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return JSONResponse({"ok": True, "user": user})


@app.patch("/api/admin/users/{user_id}/role")
async def admin_update_role(
    user_id: int,
    payload: UpdateRolePayload,
    current_user: dict[str, object] = Depends(_require_admin),
) -> JSONResponse:
    if current_user["role"] != ROLE_SUPERADMIN:
        raise HTTPException(status_code=403, detail="Only superadmin can change user privileges.")

    target = get_user_by_id(user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")
    if target["role"] == ROLE_SUPERADMIN:
        raise HTTPException(status_code=403, detail="Cannot modify superadmin role.")
    if target["id"] == current_user["id"]:
        raise HTTPException(status_code=403, detail="Superadmin role cannot be changed here.")

    next_role = (payload.role or ROLE_USER).strip().lower()
    if next_role not in {ROLE_USER, ROLE_ADMIN}:
        raise HTTPException(status_code=400, detail="Role must be 'user' or 'admin'.")

    updated = update_user_role(user_id=user_id, role=next_role)
    if updated is None:
        raise HTTPException(status_code=404, detail="User not found.")
    return JSONResponse({"ok": True, "user": updated})


@app.delete("/api/admin/users/{user_id}")
async def admin_delete_user(user_id: int, current_user: dict[str, object] = Depends(_require_admin)) -> JSONResponse:
    target = get_user_by_id(user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")

    if target["role"] == ROLE_SUPERADMIN:
        raise HTTPException(status_code=403, detail="Cannot remove the superadmin account.")
    if target["id"] == current_user["id"]:
        raise HTTPException(status_code=403, detail="You cannot remove your own account.")

    if current_user["role"] == ROLE_ADMIN and target["role"] != ROLE_USER:
        raise HTTPException(status_code=403, detail="Admins can only remove standard users.")

    delete_user_and_data(user_id)
    return JSONResponse({"ok": True})


@app.get("/api/ml/status")
async def ml_status() -> JSONResponse:
    recommender = app_state.get("recommender")
    return JSONResponse(
        {
            "ready": recommender is not None,
            "metadata": app_state.get("ml_meta", {}),
        }
    )


@app.get("/api/nvidia-llm/status")
async def nvidia_llm_status() -> JSONResponse:
    return JSONResponse({"ok": True, "metadata": app_state.get("nvidia_llm_meta", {})})


@app.post("/api/ml/retrain")
async def ml_retrain(current_user: dict[str, object] = Depends(_require_admin)) -> JSONResponse:
    try:
        recommender = load_or_train_model(force_retrain=True)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"ML retrain failed: {exc}") from exc
    app_state["recommender"] = recommender
    app_state["ml_meta"] = recommender.metadata
    return JSONResponse({"ok": True, "metadata": recommender.metadata})


@app.post("/api/scan")
async def scan_file(
    file: UploadFile | None = File(default=None),
    language: Optional[str] = Form(default=None),
    code: Optional[str] = Form(default=None),
    code_filename: Optional[str] = Form(default=None),
    current_user: dict[str, object] = Depends(_require_user),
) -> JSONResponse:
    if app_state.get("scanner") is None:
        raise HTTPException(status_code=503, detail="Scanner is still initializing. Try again shortly.")

    scanner: ScannerEngine = app_state["scanner"]

    if file is not None:
        data = await file.read()
        filename = file.filename or "uploaded_file"

        is_zip = Path(filename).suffix.lower() == ".zip"
        if is_zip:
            if len(data) > MAX_ZIP_UPLOAD_SIZE_BYTES:
                raise HTTPException(status_code=413, detail="ZIP too large. Upload archives up to 25MB.")
            sources = _zip_sources(data)
            if not sources:
                raise HTTPException(
                    status_code=400,
                    detail="ZIP has no supported non-empty source files. Include .py, .java, .c/.cpp/.h files.",
                )
            scan_output = scanner.scan_many(sources=sources, archive_name=filename)
            scan_language = scan_output["summary"]["language"]
        else:
            if len(data) > MAX_UPLOAD_SIZE_BYTES:
                raise HTTPException(status_code=413, detail="File too large. Upload files up to 2MB.")
            content = data.decode("utf-8", errors="ignore")
            if not content.strip():
                raise HTTPException(status_code=400, detail="Uploaded file is empty.")
            detected_language = infer_language(filename, language)
            scan_output = scanner.scan(content=content, language=detected_language, filename=filename, source_path=filename)
            scan_language = detected_language
    else:
        snippet = (code or "").strip()
        if not snippet:
            raise HTTPException(status_code=400, detail="Upload a file/zip or paste code to scan.")

        synthetic_name = (code_filename or "snippet.py").strip() or "snippet.py"
        try:
            scan_language = infer_language(synthetic_name, language)
        except HTTPException:
            if not language:
                raise HTTPException(
                    status_code=400,
                    detail="Select language for pasted code or provide filename with supported extension.",
                )
            raise

        scan_output = scanner.scan(content=snippet, language=scan_language, filename=synthetic_name, source_path=synthetic_name)
        filename = synthetic_name

    recommender = app_state.get("recommender")
    if recommender is not None:
        scan_output = recommender.enrich_scan_output(scan_output)

    scan_id = save_scan(int(current_user["id"]), filename, scan_language, scan_output)

    payload = get_scan(scan_id, requester_user_id=int(current_user["id"]), include_all=current_user["role"] == ROLE_SUPERADMIN)
    if payload is None:
        raise HTTPException(status_code=500, detail="Unable to load scan output.")
    return JSONResponse(payload)


@app.get("/api/scans")
async def scans(
    user_id: Optional[int] = None,
    current_user: dict[str, object] = Depends(_require_user),
) -> JSONResponse:
    include_all = current_user["role"] == ROLE_SUPERADMIN
    target_user_id = user_id if include_all else None
    items = list_scans(
        requester_user_id=int(current_user["id"]),
        limit=60,
        include_all=include_all,
        target_user_id=target_user_id,
    )
    return JSONResponse({"items": items})


@app.get("/api/scans/{scan_id}")
async def scan_details(scan_id: int, current_user: dict[str, object] = Depends(_require_user)) -> JSONResponse:
    payload = get_scan(
        scan_id,
        requester_user_id=int(current_user["id"]),
        include_all=current_user["role"] == ROLE_SUPERADMIN,
    )
    if not payload:
        raise HTTPException(status_code=404, detail="Scan not found")
    return JSONResponse(payload)


@app.get("/api/scans/{scan_id}/findings/{finding_id}")
async def finding_details(scan_id: int, finding_id: int, current_user: dict[str, object] = Depends(_require_user)) -> JSONResponse:
    payload = get_finding(
        scan_id,
        finding_id,
        requester_user_id=int(current_user["id"]),
        include_all=current_user["role"] == ROLE_SUPERADMIN,
    )
    if not payload:
        raise HTTPException(status_code=404, detail="Finding not found")
    return JSONResponse(payload)


@app.post("/api/scans/{scan_id}/findings/{finding_id}/llm-fix")
async def generate_finding_llm_fix(
    scan_id: int,
    finding_id: int,
    current_user: dict[str, object] = Depends(_require_user),
) -> JSONResponse:
    include_all = current_user["role"] == ROLE_SUPERADMIN
    payload = get_finding(
        scan_id,
        finding_id,
        requester_user_id=int(current_user["id"]),
        include_all=include_all,
    )
    if payload is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    nvidia_llm = _get_available_nvidia_llm()
    if nvidia_llm is None:
        meta = app_state.get("nvidia_llm_meta", {}) or {}
        raise HTTPException(
            status_code=503,
            detail=f"NVIDIA LLM unavailable. {meta.get('status', 'configure NVIDIA_API_KEY first.')}",
        )

    try:
        generated = nvidia_llm.generate_finding_fix(payload["finding"], payload["scan"])
    except Exception as exc:
        app_state["nvidia_llm_meta"] = nvidia_llm.metadata
        raise HTTPException(status_code=502, detail=f"NVIDIA generation failed: {exc}") from exc

    updated = update_finding_llm_fix(
        scan_id,
        finding_id,
        llm_resolution=str(generated.get("llm_resolution", "")),
        llm_confidence=float(generated.get("llm_confidence", 0)),
        llm_reference=str(generated.get("llm_reference", "")),
        llm_patch_excerpt=str(generated.get("llm_patch_excerpt", "")),
        requester_user_id=int(current_user["id"]),
        include_all=include_all,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Finding not found")

    app_state["nvidia_llm_meta"] = nvidia_llm.metadata
    refreshed = get_finding(
        scan_id,
        finding_id,
        requester_user_id=int(current_user["id"]),
        include_all=include_all,
    )
    if refreshed is None:
        raise HTTPException(status_code=500, detail="Generated fix but failed to reload finding.")

    return JSONResponse({"ok": True, "finding": refreshed["finding"], "metadata": app_state.get("nvidia_llm_meta", {})})


@app.get("/api/scans/{scan_id}/report.pdf")
async def scan_pdf(scan_id: int, current_user: dict[str, object] = Depends(_require_user)) -> Response:
    payload = get_scan(
        scan_id,
        requester_user_id=int(current_user["id"]),
        include_all=current_user["role"] == ROLE_SUPERADMIN,
    )
    if not payload:
        raise HTTPException(status_code=404, detail="Scan not found")

    pdf_data = build_pdf_report(payload)
    filename = f"scan_{scan_id}_report.pdf"
    return Response(
        content=pdf_data,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
