from pathlib import Path
import secrets
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, StreamingResponse
import csv
import io
from sentinel.store import Store
from sentinel.host import host_snapshot


def create_app(db_path, token):
    if not token or len(token) < 24:
        raise ValueError('Set an API token of at least 24 characters.')
    store = Store(db_path)
    app = FastAPI(title='SentinelOS', version='0.1.0', docs_url=None, redoc_url=None, openapi_url=None)

    def authenticate(authorization: str = Header(default='')):
        prefix = 'Bearer '
        if not authorization.startswith(prefix) or not secrets.compare_digest(authorization[len(prefix):].encode(), token.encode()):
            raise HTTPException(401, 'Invalid or missing token', headers={'WWW-Authenticate': 'Bearer'})

    @app.get('/', response_class=HTMLResponse)
    def dashboard():
        return HTMLResponse(Path(__file__).with_name('dashboard.html').read_text(), headers={
            'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
            'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})

    @app.get('/api/summary', dependencies=[Depends(authenticate)])
    def summary():
        return store.summary()

    @app.get('/api/host', dependencies=[Depends(authenticate)])
    def host():
        return host_snapshot()

    @app.get('/api/events', dependencies=[Depends(authenticate)])
    def events(limit: int = Query(100, ge=1, le=1000), severity: str | None = Query(None, pattern='^(low|medium|high)$')):
        return store.recent(limit, severity)

    @app.get('/api/report.csv', dependencies=[Depends(authenticate)])
    def report():
        rows = store.recent(1000)
        output = io.StringIO()
        fields = ['id', 'timestamp', 'kind', 'severity', 'subject', 'detail', 'source']
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        # Avoid spreadsheet formula interpretation for attacker-controlled text.
        for row in rows:
            writer.writerow({k: "'" + v if isinstance(v, str) and v.lstrip().startswith(('=', '+', '-', '@')) else v for k, v in row.items()})
        return StreamingResponse(iter([output.getvalue()]), media_type='text/csv', headers={'Content-Disposition': 'attachment; filename=sentinel-events.csv'})

    return app
