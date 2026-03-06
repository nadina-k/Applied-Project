import io
import posixpath
import zipfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .config import (
    EXTENSION_TO_LANGUAGE,
    MAX_UPLOAD_SIZE_BYTES,
    MAX_ZIP_FILES,
    MAX_ZIP_MEMBER_SIZE_BYTES,
    MAX_ZIP_UPLOAD_SIZE_BYTES,
    SUPPORTED_LANGUAGES,
)
from .dataset_rules import load_or_generate_rules
from .db import get_scan, init_db, list_scans, save_scan
from .llm_groq import build_remediator_from_env, run_llm_connectivity_test
from .pdf_report import build_pdf_report
from .remediation_ml import load_or_train_model
from .scanner import ScannerEngine

app_state = {
    "scanner": None,
    "catalog": None,
    "recommender": None,
    "ml_meta": None,
    "llm_recommender": None,
    "llm_meta": {"enabled": False},
}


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
    llm_recommender = build_remediator_from_env()
    app_state["llm_recommender"] = llm_recommender
    app_state["llm_meta"] = llm_recommender.metadata if llm_recommender else {"enabled": False}
    yield


app = FastAPI(title="Lightweight SAST Dashboard", lifespan=lifespan)

BASE_DIR = Path(__file__).resolve().parent
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def infer_language(filename: str, language: Optional[str]) -> str:
    if language:
        normalized = language.strip().lower()
        if normalized in SUPPORTED_LANGUAGES:
            return normalized

    ext = Path(filename).suffix.lower()
    detected = EXTENSION_TO_LANGUAGE.get(ext)
    if detected:
        return detected
    raise HTTPException(status_code=400, detail="Unsupported file type. Use .py, .java, .cpp/.c/.h files, or upload a .zip archive.")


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

        # normalize and reject suspicious traversal paths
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


@app.get("/api/ml/status")
async def ml_status() -> JSONResponse:
    recommender = app_state.get("recommender")
    return JSONResponse(
        {
            "ready": recommender is not None,
            "metadata": app_state.get("ml_meta", {}),
        }
    )


@app.get("/api/llm/status")
async def llm_status() -> JSONResponse:
    llm_recommender = app_state.get("llm_recommender")
    return JSONResponse(
        {
            "ready": llm_recommender is not None,
            "metadata": app_state.get("llm_meta", {"enabled": False}),
        }
    )


@app.get("/api/llm/test")
async def llm_test() -> JSONResponse:
    llm_recommender = app_state.get("llm_recommender")
    if llm_recommender is None:
        return JSONResponse({"ok": False, "error": "LLM remediator is not configured (missing GROQ_API_KEY)."})
    result = run_llm_connectivity_test(llm_recommender)
    return JSONResponse(result)


@app.post("/api/ml/retrain")
async def ml_retrain() -> JSONResponse:
    try:
        recommender = load_or_train_model(force_retrain=True)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"ML retrain failed: {exc}") from exc
    app_state["recommender"] = recommender
    app_state["ml_meta"] = recommender.metadata
    return JSONResponse({"ok": True, "metadata": recommender.metadata})


@app.post("/api/scan")
async def scan_file(file: UploadFile = File(...), language: Optional[str] = Form(default=None)) -> JSONResponse:
    if app_state.get("scanner") is None:
        raise HTTPException(status_code=503, detail="Scanner is still initializing. Try again shortly.")

    data = await file.read()
    scanner: ScannerEngine = app_state["scanner"]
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

    recommender = app_state.get("recommender")
    if recommender is not None:
        scan_output = recommender.enrich_scan_output(scan_output)
    llm_recommender = app_state.get("llm_recommender")
    if llm_recommender is not None:
        scan_output = llm_recommender.enrich_scan_output(scan_output)

    scan_id = save_scan(filename, scan_language, scan_output)

    payload = get_scan(scan_id)
    return JSONResponse(payload)


@app.get("/api/scans")
async def scans() -> JSONResponse:
    return JSONResponse({"items": list_scans(limit=30)})


@app.get("/api/scans/{scan_id}")
async def scan_details(scan_id: int) -> JSONResponse:
    payload = get_scan(scan_id)
    if not payload:
        raise HTTPException(status_code=404, detail="Scan not found")
    return JSONResponse(payload)


@app.get("/api/scans/{scan_id}/report.pdf")
async def scan_pdf(scan_id: int) -> Response:
    payload = get_scan(scan_id)
    if not payload:
        raise HTTPException(status_code=404, detail="Scan not found")

    pdf_data = build_pdf_report(payload)
    filename = f"scan_{scan_id}_report.pdf"
    return Response(
        content=pdf_data,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
