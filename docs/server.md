# DocFence HTTP server (optional)

The core package has no server dependencies. Install the extra and run the
sidecar locally:

```bash
pip install "docfence[server]"
uvicorn docfence.server:app --host 127.0.0.1 --port 8000
```

## Endpoints

- `GET /healthz` — returns `{"status": "ok", "version": ...}`.
- `POST /scan` — multipart upload with a `file` field; returns the scan
  report as JSON. Add `?output=sarif` for SARIF 2.1.0.

```bash
curl -F file=@document.html http://127.0.0.1:8000/scan
curl -F file=@document.pdf "http://127.0.0.1:8000/scan?output=sarif"
```

## Safety limits

- Uploads are capped at 10 MiB by default (`create_app(max_bytes=...)`);
  larger requests get HTTP 413, empty files HTTP 400.
- The client-supplied filename is never used as a path — only a sanitized
  extension is kept for format detection, so path traversal is impossible.
- Uploads are written to a temporary file that is always deleted after the
  scan, including on error.
- Bind to localhost or put the service behind your own auth/reverse proxy;
  it intentionally ships without authentication.
