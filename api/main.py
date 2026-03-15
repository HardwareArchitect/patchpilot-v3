from __future__ import annotations
import shutil
import uuid
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

from app.orchestrator import run_pipeline

app = FastAPI(title="PatchPilot v3.1")

ROOT = Path(__file__).resolve().parents[1]
RUNS_DIR = ROOT / "runs"
UI_FILE = ROOT / "ui_web" / "index.html"
UPLOADS_DIR = ROOT / "uploads"
RUNS_DIR.mkdir(parents=True, exist_ok=True)
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

@app.get("/", response_class=HTMLResponse)
def ui() -> str:
    return UI_FILE.read_text(encoding="utf-8")

@app.get("/health")
def health() -> dict:
    return {"ok": True}

@app.post("/api/scan")
async def scan_upload(
    file: UploadFile = File(...),
    use_ollama: Optional[bool] = Form(False),
    ollama_model: Optional[str] = Form("phi3:mini"),
):
    suffix = Path(file.filename or "upload.bin").suffix
    upload_path = UPLOADS_DIR / f"{uuid.uuid4().hex[:12]}{suffix}"
    with upload_path.open("wb") as f:
        shutil.copyfileobj(file.file, f)

    result = run_pipeline(upload_path=upload_path, use_ollama=bool(use_ollama), ollama_model=str(ollama_model or "phi3:mini"))
    return JSONResponse(result)

@app.get("/artifact")
def get_artifact(path: str):
    file_path = Path(path).resolve()
    if not file_path.exists() or not file_path.is_file():
        raise HTTPException(status_code=404, detail="Artifact not found")
    return FileResponse(file_path)
