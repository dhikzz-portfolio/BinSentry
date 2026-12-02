# BinSentry Repository Audit

## Audit date
2026-11-18 UTC

## Repository boundary
- Target: `C:\Users\HW-02\binsentry-lab`
- Initial state: directory did not exist; created as a new Git repository.
- Branch: `master`
- Initial Git state: empty repository, no prior application files, no remote, no user changes to preserve.

## Blueprint source
`C:\Users\HW-02\Downloads\Blueprint & Spesifikasi Proyek_ BinSentry (Static Malware & APK Reverse Engineering Lab).docx`

## Initial module mapping

| Module | Status | Finding | Plan |
|---|---|---|---|
| Quarantine | Missing | No source files | Implement private temporary storage, size/name/content validation, cleanup in `finally`. |
| Hash engine | Missing | No source files | Stream MD5/SHA-256 during ingestion. |
| Magic detector | Missing | No source files | Detect PE, ZIP/APK, ELF, PDF and unknown formats; compare extension. |
| Entropy | Missing | No source files | Bounded Shannon entropy for file and parser-provided sections. |
| APK inspector | Missing | No source files | Optional Androguard/apkutils integration; ZIP validation and explicit unavailable/error state. |
| PE inspector | Missing | No source files | Optional pefile integration; validate parser errors and expose sections/import indicators. |
| IOC extractor | Missing | No source files | Bounded ASCII/UTF-8/UTF-16LE extraction with validated, deduplicated IOC types and defanging. |
| YARA engine | Missing | No source files | Compile rules independently, surface invalid-rule errors, scan bytes only. |
| Threat scorer | Missing | No source files | One contribution per finding category, cap at 100, explainable evidence. |
| Database | Missing | No source files | SQLAlchemy 2 with SQLite default, foreign keys/cascade, SHA-256 deduplication plus analysis profile. |
| REST API | Missing | No source files | FastAPI endpoints from blueprint with consistent errors and bounded pagination. |
| Dashboard | Missing | No source files | React/Vite/TypeScript/Tailwind/Recharts connected to API, no dummy analysis data. |
| Testing | Missing | No source files | Safe synthetic fixtures and unit/API/integration coverage. |

## Security risks to control
1. Uploaded binaries are untrusted and must never be executed.
2. Quarantine paths must not be user-controlled or publicly served.
3. Archive/parser processing requires bounded inputs and controlled failures.
4. IOC values must never trigger network access or become active links by default.
5. Optional native/security libraries may be unavailable; that must be represented as an incomplete analysis, never as CLEAN.
6. Reports must not persist the original binary.

## Implementation decisions
- New project because no BinSentry repository existed at the confirmed path.
- SQLite is the development default; SQLAlchemy keeps the model portable to MariaDB.
- Binary analyzers operate on bytes/files only; no dynamic execution capability will be added.
- Optional `pefile`, Androguard/apkutils, `yara-python`, and python-magic integrations will report capability/error status explicitly when unavailable.
- Deduplication includes an analyzer profile/version so stale reports are not treated as equivalent after analyzer/rule changes.
