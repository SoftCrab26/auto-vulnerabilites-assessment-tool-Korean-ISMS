from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import GUIDELINES_SEED
from app.models import Guideline

_KNOWN_OS = ["Linux", "Windows", "DBMS", "PC", "Network"]
_CODE_KEY = re.compile(r"^([A-Za-z]+)-(\d+)$")

_DEFAULT_THREAT_CODES = {
    ("Linux", "U-01"): "TT-14",
    ("Linux", "U-02"): "TT-07",
    ("Linux", "U-03"): "TT-06",
    ("Linux", "U-04"): "TT-07",
    ("Linux", "U-05"): "TT-06",
    ("PC", "PC-01"): "TT-07",
    ("PC", "PC-02"): "TT-07",
    ("PC", "PC-03"): "TT-14",
    ("PC", "PC-04"): "TT-14",
    ("PC", "PC-05"): "TT-15",
    ("PC", "PC-06"): "TT-15",
    ("PC", "PC-07"): "TT-13",
    ("PC", "PC-08"): "TT-13",
    ("PC", "PC-09"): "TT-13",
    ("PC", "PC-10"): "TT-15",
    ("PC", "PC-11"): "TT-15",
    ("PC", "PC-12"): "TT-14",
    ("PC", "PC-13"): "TT-15",
    ("PC", "PC-14"): "TT-15",
    ("PC", "PC-15"): "TT-15",
    ("PC", "PC-16"): "TT-14",
    ("PC", "PC-17"): "TT-14",
    ("PC", "PC-18"): "TT-14",
}


def _threat_code_of(os_type: str, code: str, explicit: str = "") -> str:
    raw = (explicit or "").strip()
    if raw:
        return raw
    return _DEFAULT_THREAT_CODES.get((os_type, code), "")


def _code_sort_key(code: str) -> tuple:
    m = _CODE_KEY.match((code or "").strip())
    if m:
        return (m.group(1).upper(), int(m.group(2)))
    return ((code or "").upper(), 0)


def seed_guidelines(db: Session) -> None:
    """Insert missing seed rows from guidelines.json. Does not overwrite DB edits."""
    path = Path(GUIDELINES_SEED)
    if not path.exists():
        return
    items = json.loads(path.read_text(encoding="utf-8"))
    existing = {
        (g.os_type, g.code): g
        for g in db.query(Guideline).all()
    }
    added = 0
    updated = 0
    for item in items:
        os_type = item.get("os_type", "Linux")
        code = item.get("code", "")
        if not code:
            continue
        threat = _threat_code_of(os_type, code, item.get("threat_code", ""))
        found = existing.get((os_type, code))
        if found is not None:
            placeholder = found.os_type == "Linux" and found.code == "U-05" and found.title == "패스 경로 설정"
            if placeholder:
                found.title = item.get("title", found.title)
                found.remediation = item.get("remediation", found.remediation)
                found.pass_comment = item.get("pass_comment", found.pass_comment)
                found.fail_comment = item.get("fail_comment", found.fail_comment)
                found.threat_code = threat or found.threat_code
                updated += 1
            elif threat and not (found.threat_code or "").strip():
                found.threat_code = threat
                updated += 1
            continue
        db.add(
            Guideline(
                os_type=os_type,
                code=code,
                title=item.get("title", ""),
                threat_code=threat,
                remediation=item.get("remediation", ""),
                pass_comment=item.get("pass_comment", ""),
                fail_comment=item.get("fail_comment", ""),
            )
        )
        added += 1
    if added or updated or db.query(Guideline).count() == 0:
        db.commit()


def guidelines_as_dicts(db: Session) -> list[dict[str, Any]]:
    rows = db.query(Guideline).all()
    return [
        {
            "os_type": g.os_type,
            "code": g.code,
            "title": g.title,
            "threat_code": g.threat_code,
            "remediation": g.remediation,
            "pass_comment": g.pass_comment,
            "fail_comment": g.fail_comment,
        }
        for g in rows
    ]


def list_os_types(db: Session) -> list[str]:
    found = {r[0] for r in db.query(Guideline.os_type).distinct().all() if r[0]}
    extra = sorted(found - set(_KNOWN_OS))
    return ["전체"] + _KNOWN_OS + extra


def list_guidelines(
    db: Session,
    os_type: str = "Linux",
    q: str = "",
) -> list[Guideline]:
    query = db.query(Guideline)
    if os_type and os_type != "전체":
        query = query.filter(Guideline.os_type == os_type)
    rows = list(query.all())
    rows.sort(key=lambda g: (g.os_type, _code_sort_key(g.code)))
    needle = (q or "").strip().lower()
    if needle:
        rows = [
            g
            for g in rows
            if needle in (g.code or "").lower()
            or needle in (g.threat_code or "").lower()
            or needle in (g.title or "").lower()
            or needle in (g.os_type or "").lower()
        ]
    return rows


def update_guideline(
    db: Session,
    guideline_id: int,
    *,
    title: str,
    remediation: str,
    pass_comment: str,
    fail_comment: str,
    code: str | None = None,
    threat_code: str | None = None,
) -> tuple[Guideline | None, str]:
    row = db.query(Guideline).filter(Guideline.id == guideline_id).first()
    if row is None:
        return None, "항목을 찾을 수 없습니다."
    row.title = title
    row.remediation = remediation
    row.pass_comment = pass_comment
    row.fail_comment = fail_comment
    if threat_code is not None:
        row.threat_code = threat_code.strip()
    if code is not None:
        cleaned = code.strip()
        if cleaned:
            row.code = cleaned
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return None, f"{row.os_type} / {code} 항목이 이미 있습니다."
    db.refresh(row)
    return row, ""


def create_guideline(
    db: Session,
    *,
    os_type: str,
    code: str,
    title: str,
    remediation: str,
    pass_comment: str,
    fail_comment: str,
    threat_code: str = "",
) -> tuple[Guideline | None, str]:
    os_type = (os_type or "").strip() or "Linux"
    code = (code or "").strip()
    if not code:
        return None, "항목 코드를 입력하세요."
    exists = (
        db.query(Guideline)
        .filter(Guideline.os_type == os_type, Guideline.code == code)
        .first()
    )
    if exists:
        return None, f"{os_type} / {code} 항목이 이미 있습니다."
    row = Guideline(
        os_type=os_type,
        code=code,
        title=title or "",
        threat_code=_threat_code_of(os_type, code, threat_code),
        remediation=remediation or "",
        pass_comment=pass_comment or "",
        fail_comment=fail_comment or "",
    )
    db.add(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return None, f"{os_type} / {code} 항목이 이미 있습니다."
    db.refresh(row)
    return row, ""


def delete_guideline(db: Session, guideline_id: int) -> bool:
    row = db.query(Guideline).filter(Guideline.id == guideline_id).first()
    if row is None:
        return False
    db.delete(row)
    db.commit()
    return True
