"""Discovery: suggested rules with evidence and the company's relationship graph, /admin/v1/discovery.

Reads only. An uploaded scan is used for this response and not stored, and no access rule, publish or approval
changes. Each company sees only its own drafted rules and its own users and records. Uploads are company admin
actions and are audited.
"""
from fastapi import APIRouter, Depends, HTTPException, Request
from starlette.datastructures import UploadFile

from admin import discovery
from admin.auth import User, require_admin, require_company_user, require_step_up
from admin.routes_rules import MULTIPART_OVERHEAD, _rows

router = APIRouter()


def _company_rows(request: Request, company: str) -> list:
    with request.app.state.store.transaction(company) as c:
        return [(r[0], r[1], r[2]) for r in _rows(c, company)]


@router.get("/discovery")
async def get_discovery(request: Request, user: User = Depends(require_company_user)):
    return discovery.build(user.company, _company_rows(request, user.company), None)


@router.post("/discovery/scan")
async def upload_scan(request: Request, user: User = Depends(require_admin),
                      _: User = Depends(require_step_up)):
    declared = request.headers.get("content-length", "")
    if not declared.isdigit() or "transfer-encoding" in request.headers:  # a chunked body has no size to check
        raise HTTPException(411, "Content-Length is required")
    if int(declared) > discovery.MAX_BYTES + MULTIPART_OVERHEAD:
        raise HTTPException(413, "scan is over 1 MB")  # refused before multipart parsing buffers the body
    form = await request.form()
    file = form.get("file")
    if not isinstance(file, UploadFile):
        raise HTTPException(422, "file is required")
    data = await file.read(discovery.MAX_BYTES + 1)
    try:
        scan = discovery.load_scan(data)
    except discovery.ScanError as exc:
        raise HTTPException(422, str(exc))
    result = discovery.build(user.company, _company_rows(request, user.company), scan)
    request.app.state.store.audit(user.company, user.username, "discovery.scan", "discovery",
                                  f"tables {len(scan['tables'])}, suggestions {len(result['suggestions'])}")
    return result
