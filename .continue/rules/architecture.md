# Deep Web Scanner Architecture

## Tech Stack
- Backend: Python 3.11+, FastAPI, SQLite, Playwright
- Frontend: React, WebSocket for real-time stats
- Container: Docker Compose (backend:8000, frontend:3000)

## Directory Structure
backend/           # FastAPI API, scanner.py (core IP/port/secrets/CVEs), api_key_tester.py, telegram_manager.py, smb_scanner.py
frontend/src/      # App.jsx (Scanner UI), APIKeyManager.jsx, TelegramManager.jsx, DatabaseQuery.jsx, SMBScanner.jsx
input/ip_ranges.txt # Targets: CIDR, ranges, single IPs
data/scanner.db    # SQLite findings
results/           # JSON exports
screenshots/       # Playwright captures

## Key Components
- scanner.py: Multi-format input, randomized ports (40+), secrets (40+ patterns), hashes, default creds, CVEs
- api.py: /api/scan/status/start/stop, /api/results, /api/apikeys
- API Key Manager: Auto-ingest/test/cleanup (OpenAI/AWS/Stripe/etc.)
- Telegram Manager: Token validation, message fetch, webhook display
- SMB Scanner: Share discovery, perms, enum
