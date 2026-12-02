# BinSentry Deployment Guide

**Release posture:** **STAGING-READY; production hardening still required.** See [`FINAL_ACCEPTANCE_REPORT.md`](FINAL_ACCEPTANCE_REPORT.md) for the current DOD-01..DOD-20 matrix.

## Preconditions

- Windows or Linux host with Python 3.11+ and Node.js/npm.
- Dedicated service account and private writable quarantine directory.
- Network policy limited to the required frontend/API connection.
- Synthetic fixtures only; no live malware is required.
- Use the tested Python 3.11 environment for acceptance.

## Backend setup

From the repository root:

```text
python -m venv .venv311
.venv311\Scripts\python.exe -m pip install -r requirements.txt
.venv311\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Recommended environment variables:

```text
BINSENTRY_QUARANTINE=C:\ProgramData\BinSentry\quarantine
BINSENTRY_CORS_ORIGINS=http://127.0.0.1:5173
```

The quarantine directory must not be served as static content. Reports contain metadata/findings, not the original binary.

## Frontend setup

```text
cd frontend
npm ci
npm run typecheck
npm test -- --run
npm run build
```

Serve `frontend/dist` through a production web server and proxy `/api` and `/health` to the backend. Do not expose the Vite development server as the production boundary.

The audited build succeeds. `vendor-charts` is **395.54 kB** minified; keep monitoring the chunk size. Playwright Chromium E2E is verified separately from frontend unit/type/build gates.

## Verification before promotion

```text
.venv311\Scripts\python.exe -m pytest -q
.venv311\Scripts\python.exe -m pytest -q tests/test_native_parsers.py tests/test_yara_native.py
.venv311\Scripts\python.exe -m compileall -q app tests
cd frontend
npm run typecheck
npm run build
npm audit
```

Actual current evidence:

- Backend `.venv311`: **25 passed, 0 failed**.
- Native YARA: import works, version **4.5.4**; native YARA tests pass.
- Native parser dependencies: `pefile` **2024.8.26** and `androguard` **4.1.4** imports work; parser tests pass.
- Python compilation: `compileall -q app tests` passes.
- Frontend Vitest: **3 passed**; typecheck and build pass.
- Frontend build: `vendor-charts` **395.54 kB** minified.
- `npm audit --omit=dev` and full `npm audit`: **0 vulnerabilities**.
- Browser E2E: Playwright Chromium **3 passed**.

Before promotion, verify API responses include `x-request-id`, `x-content-type-options: nosniff`, `x-frame-options: DENY`, and `referrer-policy: no-referrer`.

## Operational safety

- Keep the 50 MiB upload limit and monitor quarantine disk usage.
- Do not execute, mount, interpret, or submit uploaded artifacts externally.
- Keep extracted URLs/IPs/domains inert; do not perform DNS/HTTP lookups.
- Add rate limiting, worker isolation/timeouts, HTTPS at the edge, and deployment resource controls before production.

## Rollback

Use the deployment platform's normal versioned rollback to a previously verified build. Preserve database/quarantine policy boundaries; do not use destructive repository cleanup commands.

## Production gate

Production promotion remains conditional. Verified browser E2E and clean dependency audits are complete; rate limiting, worker isolation/timeouts, complete parser fixture evidence, and deployment resource controls are still required before production exposure.
