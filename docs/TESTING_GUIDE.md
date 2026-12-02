# Testing Guide

Use an isolated Python environment and install `backend/requirements.txt`. Run backend tests from `backend` with `pytest -q`. The safe fixtures are synthetic: magic-byte samples, generated entropy data, benign PE/APK-like fixtures where parser libraries permit, IOC strings, and a test signature for YARA.

Run the frontend with `npm install`, then `npm run typecheck`, `npm run build`, and the configured test command. Use the API proxy for local development.

Never use live malware and never execute any uploaded fixture. A dependency unavailable in the current environment is reported as NOT RUN/BLOCKED, not converted into a passing result.
