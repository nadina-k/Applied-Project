from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .config import EXTENSION_TO_LANGUAGE, MAX_UPLOAD_SIZE_BYTES, SUPPORTED_LANGUAGES
from .dataset_rules import load_or_generate_rules
from .db import get_scan, init_db, list_scans, save_scan
from .pdf_report import build_pdf_report
from .scanner import ScannerEngine

app_state = {"scanner": None, "catalog": None}


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    catalog = load_or_generate_rules(force=False)
    app_state["catalog"] = catalog
    app_state["scanner"] = ScannerEngine(catalog)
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
    raise HTTPException(status_code=400, detail="Unsupported file type. Use .py, .java, .cpp/.c/.h files.")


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


@app.post("/api/scan")
async def scan_file(file: UploadFile = File(...), language: Optional[str] = Form(default=None)) -> JSONResponse:
    if app_state.get("scanner") is None:
        raise HTTPException(status_code=503, detail="Scanner is still initializing. Try again shortly.")

    data = await file.read()
    if len(data) > MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(status_code=413, detail="File too large. Upload files up to 2MB.")

    try:
        content = data.decode("utf-8")
    except UnicodeDecodeError:
        content = data.decode("utf-8", errors="ignore")

    if not content.strip():
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    detected_language = infer_language(file.filename or "uploaded_file", language)
    scanner: ScannerEngine = app_state["scanner"]
    scan_output = scanner.scan(content=content, language=detected_language, filename=file.filename or "uploaded_file")
    scan_id = save_scan(file.filename or "uploaded_file", detected_language, scan_output)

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
