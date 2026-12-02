# API Reference

- `POST /api/analyze` — multipart field `file`; validates, analyzes, persists, and returns a report. Duplicate valid reports may return a cached result.
- `GET /api/reports?limit=&skip=&risk_level=` — bounded paginated report summaries.
- `GET /api/reports/{id}` — full report with static findings.
- `GET /api/rules` — rule names and compile/validation status without internal paths.
- `DELETE /api/reports/{id}` — deletes report and cascaded findings.
- `GET /health` — service health.

Errors use a consistent `{success:false,error:{code,message}}` shape without stack traces or quarantine paths. Responses are marked `Cache-Control: no-store`; security headers include `nosniff`, `DENY`, `no-referrer`, and a restrictive `Permissions-Policy`.
