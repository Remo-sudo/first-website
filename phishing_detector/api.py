"""REST API for submitting emails for analysis and browsing scan history."""

from __future__ import annotations

from functools import lru_cache

from fastapi import Depends, FastAPI, File, HTTPException, UploadFile
from pydantic import BaseModel

from phishing_detector.database import Database
from phishing_detector.logging_config import configure_logging, get_logger
from phishing_detector.models import ScanRecord
from phishing_detector.scanner import Scanner

configure_logging()
logger = get_logger(__name__)

app = FastAPI(
    title="Phishing Detector API",
    description="Submit raw emails for phishing analysis and review scan history.",
    version="0.1.0",
)


@lru_cache(maxsize=1)
def get_scanner() -> Scanner:
    return Scanner()


def get_database() -> Database:
    return get_scanner().database


class FindingOut(BaseModel):
    category: str
    name: str
    description: str
    severity: float


class ScanOut(BaseModel):
    id: int
    sender: str | None
    subject: str | None
    score: float
    verdict: str
    findings: list[FindingOut]


class ScanSummaryOut(BaseModel):
    id: int
    sender: str | None
    subject: str | None
    score: float
    verdict: str


class RawEmailIn(BaseModel):
    raw_email: str


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/scans", response_model=ScanOut)
def create_scan_from_json(
    payload: RawEmailIn, scanner: Scanner = Depends(get_scanner)
) -> ScanOut:
    result = scanner.scan(payload.raw_email)
    return ScanOut(
        id=result.record_id,
        sender=result.parsed.from_address,
        subject=result.parsed.subject,
        score=result.score.score,
        verdict=result.score.verdict,
        findings=[FindingOut(**f.__dict__) for f in result.score.findings],
    )


@app.post("/scans/upload", response_model=ScanOut)
async def create_scan_from_upload(
    file: UploadFile = File(...), scanner: Scanner = Depends(get_scanner)
) -> ScanOut:
    raw = await file.read()
    result = scanner.scan(raw, source_filename=file.filename)
    return ScanOut(
        id=result.record_id,
        sender=result.parsed.from_address,
        subject=result.parsed.subject,
        score=result.score.score,
        verdict=result.score.verdict,
        findings=[FindingOut(**f.__dict__) for f in result.score.findings],
    )


@app.get("/scans", response_model=list[ScanSummaryOut])
def list_scans(limit: int = 20, database: Database = Depends(get_database)) -> list[ScanSummaryOut]:
    with database.session() as session:
        records = (
            session.query(ScanRecord).order_by(ScanRecord.created_at.desc()).limit(limit).all()
        )
        return [
            ScanSummaryOut(
                id=r.id, sender=r.sender, subject=r.subject, score=r.risk_score, verdict=r.verdict
            )
            for r in records
        ]


@app.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: int, database: Database = Depends(get_database)) -> ScanOut:
    with database.session() as session:
        record = session.get(ScanRecord, scan_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        return ScanOut(
            id=record.id,
            sender=record.sender,
            subject=record.subject,
            score=record.risk_score,
            verdict=record.verdict,
            findings=[
                FindingOut(
                    category=f.category,
                    name=f.name,
                    description=f.description,
                    severity=f.severity,
                )
                for f in record.findings
            ],
        )
