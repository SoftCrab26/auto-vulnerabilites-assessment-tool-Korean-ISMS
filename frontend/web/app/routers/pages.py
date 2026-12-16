from __future__ import annotations

from urllib.parse import quote
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from starlette.status import HTTP_303_SEE_OTHER

from app.config import MAX_UPLOAD_BYTES, UPLOAD_DIR
from app.db import get_db
from app.deps import require_user
from app.models import DiagnosticItem, Guideline, HostReport
from app.services.guidelines import (
    create_guideline,
    delete_guideline,
    guidelines_as_dicts,
    list_guidelines,
    list_os_types,
    update_guideline,
)
from app.services.json_parser import parse_json_report
from app.services.detail_to_risk import list_detailed_exports
from app.services.stats import compute_stats, filter_diagnostics, filter_reports, load_reports

router = APIRouter(tags=["pages"])
_TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))


def _authed(request: Request):
    user = require_user(request)
    if isinstance(user, RedirectResponse):
        return user
    return user


@router.get("/", response_class=HTMLResponse)
async def dashboard(
    request: Request,
    host_type: str = "전체",
    db: Session = Depends(get_db),
):
    user = _authed(request)
    if isinstance(user, RedirectResponse):
        return user
    reports = filter_reports(load_reports(db), host_type)
    stats = compute_stats(reports)
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "user": user,
            "active": "dashboard",
            "reports": reports,
            "stats": stats,
            "host_type": host_type,
            "host_types": ["전체", "UNIX/Linux", "DBMS", "Windows Server", "개인 PC"],
            "flash": request.query_params.get("flash"),
        },
    )


@router.get("/details", response_class=HTMLResponse)
async def details(
    request: Request,
    report_id: int | None = None,
    status: str = "전체",
    q: str = "",
    db: Session = Depends(get_db),
):
    user = _authed(request)
    if isinstance(user, RedirectResponse):
        return user
    reports = load_reports(db)
    selected = None
    if report_id:
        selected = db.query(HostReport).filter(HostReport.id == report_id).first()
    if selected is None and reports:
        selected = reports[0]
    items = filter_diagnostics(selected.diagnostics if selected else [], status, q)
    item_id = request.query_params.get("item_id")
    selected_item = None
    if item_id and selected:
        selected_item = next((i for i in selected.diagnostics if str(i.id) == item_id), None)
    if selected_item is None and items:
        selected_item = items[0]
    return templates.TemplateResponse(
        request,
        "details.html",
        {
            "user": user,
            "active": "details",
            "reports": reports,
            "selected": selected,
            "items": items,
            "selected_item": selected_item,
            "status": status,
            "q": q,
            "statuses": ["전체", "Pass", "Fail", "N/A"],
        },
    )


@router.get("/guidelines", response_class=HTMLResponse)
async def guidelines_page(
    request: Request,
    os_type: str = "전체",
    guideline_id: int | None = None,
    q: str = "",
    new: str | None = None,
    db: Session = Depends(get_db),
):
    user = _authed(request)
    if isinstance(user, RedirectResponse):
        return user
    rows = list_guidelines(db, os_type, q)
    creating = new == "1"
    selected = None
    if not creating and guideline_id:
        selected = db.query(Guideline).filter(Guideline.id == guideline_id).first()
        if selected is not None and rows and selected.id not in {g.id for g in rows}:
            selected = None
    if not creating and selected is None and rows:
        selected = rows[0]
    return templates.TemplateResponse(
        request,
        "guidelines.html",
        {
            "user": user,
            "active": "guidelines",
            "os_type": os_type,
            "os_types": list_os_types(db),
            "create_os_types": [t for t in list_os_types(db) if t != "전체"],
            "q": q,
            "rows": rows,
            "selected": selected,
            "creating": creating,
            "reports": load_reports(db),
            "flash": request.query_params.get("flash"),
            "error": request.query_params.get("error"),
        },
    )


@router.post("/guidelines/save")
async def guidelines_save(
    request: Request,
    db: Session = Depends(get_db),
    guideline_id: int = Form(...),
    os_type: str = Form("전체"),
    q: str = Form(""),
    code: str = Form(""),
    title: str = Form(""),
    remediation: str = Form(""),
    pass_comment: str = Form(""),
    fail_comment: str = Form(""),
    threat_code: str = Form(""),
):
    user = _authed(request)
    if isinstance(user, RedirectResponse):
        return user
    row, err = update_guideline(
        db,
        guideline_id,
        title=title,
        remediation=remediation,
        pass_comment=pass_comment,
        fail_comment=fail_comment,
        code=code,
        threat_code=threat_code,
    )
    if err or row is None:
        return RedirectResponse(
            f"/guidelines?os_type={quote(os_type)}&q={quote(q)}&guideline_id={guideline_id}&error={quote(err or 'failed')}",
            status_code=HTTP_303_SEE_OTHER,
        )
    return RedirectResponse(
        f"/guidelines?os_type={quote(os_type)}&q={quote(q)}&guideline_id={row.id}&flash=saved",
        status_code=HTTP_303_SEE_OTHER,
    )


@router.post("/guidelines/create")
async def guidelines_create(
    request: Request,
    db: Session = Depends(get_db),
    os_type: str = Form("Linux"),
    filter_os_type: str = Form("전체"),
    q: str = Form(""),
    code: str = Form(""),
    title: str = Form(""),
    remediation: str = Form(""),
    pass_comment: str = Form(""),
    fail_comment: str = Form(""),
    threat_code: str = Form(""),
):
    user = _authed(request)
    if isinstance(user, RedirectResponse):
        return user
    row, err = create_guideline(
        db,
        os_type=os_type,
        code=code,
        title=title,
        remediation=remediation,
        pass_comment=pass_comment,
        fail_comment=fail_comment,
        threat_code=threat_code,
    )
    if err or row is None:
        return RedirectResponse(
            f"/guidelines?os_type={quote(filter_os_type)}&q={quote(q)}&new=1&error={quote(err or 'failed')}",
            status_code=HTTP_303_SEE_OTHER,
        )
    return RedirectResponse(
        f"/guidelines?os_type={quote(filter_os_type)}&q={quote(q)}&guideline_id={row.id}&flash=created",
        status_code=HTTP_303_SEE_OTHER,
    )


@router.post("/guidelines/delete")
async def guidelines_delete(
    request: Request,
    db: Session = Depends(get_db),
    guideline_id: int = Form(...),
    os_type: str = Form("전체"),
    q: str = Form(""),
):
    user = _authed(request)
    if isinstance(user, RedirectResponse):
        return user
    delete_guideline(db, guideline_id)
    return RedirectResponse(
        f"/guidelines?os_type={quote(os_type)}&q={quote(q)}&flash=deleted",
        status_code=HTTP_303_SEE_OTHER,
    )


@router.get("/export", response_class=HTMLResponse)
async def export_page(request: Request, db: Session = Depends(get_db)):
    user = _authed(request)
    if isinstance(user, RedirectResponse):
        return user
    reports = load_reports(db)
    return templates.TemplateResponse(
        request,
        "export.html",
        {
            "user": user,
            "active": "export",
            "reports": reports,
            "logs": [],
            "files": [],
            "error": None,
            "detail_files": list_detailed_exports(),
            "selected_detail": "",
        },
    )


@router.post("/upload")
async def upload_reports(
    request: Request,
    db: Session = Depends(get_db),
    files: list[UploadFile] = File(...),
):
    user = _authed(request)
    if isinstance(user, RedirectResponse):
        return user

    guides = guidelines_as_dicts(db)
    uploaded = 0
    skipped = 0
    for upload in files:
        name = upload.filename or "upload.json"
        if not name.lower().endswith(".json"):
            skipped += 1
            continue
        raw = await upload.read()
        if len(raw) > MAX_UPLOAD_BYTES:
            skipped += 1
            continue
        text = raw.decode("utf-8-sig", errors="replace")
        parsed = parse_json_report(text, name, guides)
        if parsed is None:
            skipped += 1
            continue

        # Replace same hostname+ip if present
        existing = (
            db.query(HostReport)
            .filter(
                HostReport.hostname == parsed.hostname,
                HostReport.ip_address == parsed.ip_address,
            )
            .first()
        )
        if existing:
            db.delete(existing)
            db.flush()

        dest = UPLOAD_DIR / Path(name).name
        dest.write_bytes(raw)

        report = HostReport(
            hostname=parsed.hostname,
            ip_address=parsed.ip_address,
            target_os=parsed.target_os,
            inspection_date=parsed.inspection_date,
            source_filename=parsed.source_filename,
        )
        for d in parsed.diagnostics:
            report.diagnostics.append(
                DiagnosticItem(
                    code=d.code,
                    category=d.category,
                    title=d.title,
                    status=d.status,
                    severity=d.severity,
                    description=d.description,
                    evidence=d.evidence,
                    remediation=d.remediation,
                    processed_config=d.processed_config,
                    raw_config=getattr(d, "raw_config", "") or "",
                    vulnerable_config=getattr(d, "vulnerable_config", "") or "",
                    err_msg=d.err_msg,
                )
            )
        db.add(report)
        uploaded += 1
    db.commit()
    flash = f"uploaded-{uploaded}-skipped-{skipped}"
    return RedirectResponse(f"/?flash={flash}", status_code=HTTP_303_SEE_OTHER)


@router.post("/hosts/{report_id}/delete")
async def delete_host(report_id: int, request: Request, db: Session = Depends(get_db)):
    user = _authed(request)
    if isinstance(user, RedirectResponse):
        return user
    report = db.query(HostReport).filter(HostReport.id == report_id).first()
    if report:
        db.delete(report)
        db.commit()
    return RedirectResponse("/?flash=deleted", status_code=HTTP_303_SEE_OTHER)
