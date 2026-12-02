# Quarantine Security

Uploaded files are untrusted data. BinSentry uses a private service-owned quarantine directory, generated internal names, bounded streaming writes, and cleanup in success and failure paths. Client filenames are metadata only and are never used as filesystem paths.

The binary is read for hashing and static parsing only. No subprocess, shell, OS loader, JVM, script interpreter, network request, DNS lookup, or URL opening is part of analysis. The original binary is not stored in the report or served by the frontend.

Logical unlink is not a guarantee of physical secure erasure on SSDs, journaled/COW filesystems, or virtual storage. The implementation documents this limitation. Memory and swap may also retain data beyond application control.

Parser dependencies are optional and their unavailable/error states are surfaced as incomplete analysis rather than a clean verdict.
