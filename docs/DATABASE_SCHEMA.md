# Database Schema

`scan_reports` stores file metadata, hashes, analysis profile/version, entropy, score, risk level, spoofing status, bounded JSON findings, and timestamps. SHA-256 is indexed/unique within the active analysis profile policy.

`extracted_iocs` stores bounded IOC type, original value for controlled internal analysis, defanged display value or derivation, and context snippet. It references `scan_reports` with cascade delete.

`yara_matches` stores rule name, namespace, severity, bounded matched identifier/value, offset, and report foreign key with cascade delete.

The schema avoids storing the original binary. SQLAlchemy models are portable to MariaDB; SQLite is the default development engine.
