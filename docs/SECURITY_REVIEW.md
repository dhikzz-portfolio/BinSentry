# Security Review

## Required controls

- Zero-execution static analysis: review code for process creation, shell invocation, dynamic loading, JVM use, and network access on uploaded values.
- Private quarantine and generated filenames.
- 50 MiB request limit and bounded extraction/result sizes.
- No public binary route.
- Path traversal and unsafe filename handling prevented.
- IOC values defanged for display and never contacted.
- Parameterized ORM queries and transaction rollback.
- Frontend renders server findings without active IOC links.
- API errors do not expose stack traces or internal filesystem paths.

## Residual risks

Third-party parser vulnerabilities remain a deployment concern. Native optional dependencies must be pinned and updated. Static analysis cannot prove benignness or malicious execution behavior. Logical file deletion is not secure media erasure.

Final verification evidence and any unavailable tools are recorded in `IMPLEMENTATION_REPORT.md`.
