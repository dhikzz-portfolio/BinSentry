# Threat Scoring

The score is an explainable static-priority score, not a probability and not proof of malware.

Blueprint weights:

- Extension spoofing: 30
- HIGH/CRITICAL YARA finding: 40
- Toxic APK permission combination: 25
- Suspicious Win32 API group: 25
- High section entropy: 15
- Hardcoded IP/URL indicator: 15

Each category contributes once per report according to the aggregation policy; duplicates do not inflate a category. The final score is capped at 100.

Risk levels: CLEAN 0-20, SUSPICIOUS 21-55, HIGH_RISK 56-100. CLEAN means no enabled static rule crossed the configured thresholds; it is not a safety guarantee.
