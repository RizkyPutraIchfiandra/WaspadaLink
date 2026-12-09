from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.scanner import analyze

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(title="WaspadaLink", description="Penilai risiko link scam", version="1.0.0")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# Ekstensi Chrome memanggil API dari origin chrome-extension://, jadi CORS dibuka.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["POST", "GET"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048, examples=["http://bca-verifikasi.xyz/login"])


class Reason(BaseModel):
    code: str
    message: str
    weight: int


class ScanResponse(BaseModel):
    url: str
    host: str
    https: bool
    score: int
    verdict: str
    reasons: list[Reason]


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/scan", response_model=ScanResponse)
def scan(body: ScanRequest) -> dict:
    try:
        return analyze(body.url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/", response_class=FileResponse)
def demo() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")
