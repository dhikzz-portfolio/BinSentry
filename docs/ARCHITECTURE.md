# Architecture

BinSentry is split into a FastAPI backend, SQLAlchemy persistence, private quarantine storage, static analyzer modules, YARA rules, and a React/Vite frontend.

Request path:

1. Multipart upload is bounded and validated.
2. Bytes are hashed and copied into a private quarantine file with a generated name.
3. Format detection compares magic bytes/ZIP structure with the user extension.
4. Entropy, format-specific parsers, IOC extraction, and YARA operate on bytes/file paths without executing the artifact.
5. Explainable scoring and bounded findings are persisted; the quarantine file is removed in a `finally` path.
6. JSON API responses feed the dashboard; no original binary is served.

The development database is SQLite through SQLAlchemy. Models use foreign keys and cascade deletes, and the analysis profile participates in cache validity.
