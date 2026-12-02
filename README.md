# BinSentry

BinSentry is a defensive, zero-execution static analysis laboratory for APK, Windows PE, ELF, PDF, ZIP, scripts, and other binary inputs. It reads bytes and parser metadata only; uploaded artifacts are never launched, interpreted, loaded, or contacted over the network.

## Status

The backend and frontend verification gates are passing in the local development environment. Production deployment still requires operational controls such as rate limiting, worker isolation, parser timeouts, and deployment-specific review. Current evidence is recorded in `docs/IMPLEMENTATION_REPORT.md` and `docs/FINAL_ACCEPTANCE_REPORT.md`.

## Workspace

- `app/` — FastAPI service, analyzers, SQLAlchemy persistence, and quarantine handling.
- `frontend/` — React/Vite/TypeScript forensic dashboard.
- `docs/` — architecture, security, scoring, database, API, and test documentation.

## Safety boundaries

- Maximum upload size is 50 MiB.
- Original binaries are held only in a private quarantine area during analysis and are removed in cleanup paths.
- Reports store metadata and bounded findings, not the original binary.
- Extracted IPs, URLs, and domains are data only: no DNS, HTTP, URL opening, or threat-intelligence lookup is performed.
- A CLEAN score means no active static rule matched; it is not a guarantee of safety.

## Development

Backend and frontend setup/run commands will be kept in their respective manifests and the final implementation report. Run commands only after installing the declared dependencies in an isolated environment.

## Analysis limitation

Static indicators are contextual evidence. Permissions, imports, entropy, YARA matches, and regex results do not independently prove malicious behavior. Parser or rule-engine failures are reported as incomplete analysis rather than silently treated as clean.
