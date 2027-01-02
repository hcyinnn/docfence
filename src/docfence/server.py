"""Optional FastAPI HTTP wrapper (install the ``server`` extra).

This module is only imported by users who opt in, so the core package
keeps zero server dependencies:

    pip install "docfence[server]"
    uvicorn docfence.server:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import re
import tempfile
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, File, HTTPException, Query, UploadFile

from docfence import __version__
from docfence.engine import report_to_sarif, scan_file

DEFAULT_MAX_BYTES = 10 * 1024 * 1024
_SUFFIX_RE = re.compile(r"^\.[a-z0-9]{1,10}$")


def _safe_suffix(filename: str | None) -> str:
    """Return a sanitized extension; never trust the client-supplied name."""
    suffix = Path(filename or "").suffix.lower()
    return suffix if _SUFFIX_RE.match(suffix) else ".bin"


def create_app(max_bytes: int = DEFAULT_MAX_BYTES) -> FastAPI:
    app = FastAPI(title="DocFence", version=__version__)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.post("/scan")
    async def scan(
        file: Annotated[UploadFile, File()],
        output: str = Query("json", pattern="^(json|sarif)$"),
    ) -> dict[str, Any]:
        data = await file.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise HTTPException(status_code=413, detail=f"file exceeds {max_bytes} bytes")
        if not data:
            raise HTTPException(status_code=400, detail="empty file")
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                delete=False, suffix=_safe_suffix(file.filename), prefix="docfence-"
            ) as handle:
                handle.write(data)
                tmp_path = Path(handle.name)
            report = scan_file(tmp_path)
        except HTTPException:
            raise
        except Exception as exc:  # structured error, no stack trace leak
            raise HTTPException(status_code=400, detail=f"scan failed: {exc}") from exc
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
        return report_to_sarif(report) if output == "sarif" else report.to_dict()

    return app


app = create_app()

__all__ = ["DEFAULT_MAX_BYTES", "app", "create_app"]
