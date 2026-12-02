# Analysis Engine

The analysis pipeline hashes and identifies content, calculates overall entropy and parser-provided section entropy, then dispatches optional APK/PE inspection. Bounded strings are scanned for validated IP, URL, domain, Base64-like, shell-command, and cryptocurrency-wallet indicators. Rules are compiled from `backend/rules`; invalid rules are visible in rule status and do not silently produce a clean result.

APK manifests may be binary XML; parsing depends on the installed supported parser. Permission combinations and BOOT_COMPLETED receivers are reported as static capability indicators. PE imports are reported as suspicious API references, not proof of calls or behavior.
