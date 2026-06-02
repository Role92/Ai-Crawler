# Deep Web Scanner

<div align="center">

**Advanced IP Range Scanner for Security Research**

[![Docker](https://img.shields.io/badge/docker-%230db7ed.svg?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com/)
[![Python](https://img.shields.io/badge/python-3.11+-blue.svg?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![React](https://img.shields.io/badge/react-%2320232a.svg?style=for-the-badge&logo=react&logoColor=%2361DAFB)](https://reactjs.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-005571?style=for-the-badge&logo=fastapi)](https://fastapi.tiangolo.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-316192?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org/)

</div>

---

## Features

### Web Scanner
- **Three Target Modes** - input file, IP range / CIDR, or a list of single IPs (selectable in the UI)
- **Randomized Scanning** - Avoids predictable patterns
- **Multi-Port Support** - 40+ common web service ports
- **Real-time Progress** - Live IP range and scan statistics via WebSocket
- **Directory Listings** - Automatically detects and crawls open directories
- **Sensitive Files** - Config files, backups, credentials, keys
- **Inline + JS Secret Scanning** - Scans every page's HTML and same-origin `.js` bundles for secrets (not just directory listings)
- **Tech Fingerprinting** - Wappalyzer-style stack detection from headers and body
- **Sensitive-Path Probes** - `.env`, `/actuator/env`, `/.git/config`, `wp-config.php.bak`, and more
- **Version-based CVE Detection** - Checks server headers against known CVE database
- **Selectable Active CVE Probes** - Per-check "Check for Vulnerabilities" toggles; targeted, non-destructive requests confirm exploitability
- **WordPress Deep-Scan** - User enumeration, debug logs, config backups, xmlrpc.php
- **Exposed .env Detection** - Actively probes common .env file paths

### Vulnerability Detection

#### Version-based (Server Header)
Detects known CVEs in Apache, Nginx, IIS, Lighttpd, Tomcat, Jetty, HAProxy, PHP, WebLogic, JBoss, ColdFusion and more. Only CRITICAL/HIGH severity RCE, LFI, and auth-bypass CVEs are included — DoS-only and XSS-only entries are excluded.

#### Active Probes (2024/2025 CVEs)
`cve_prober.py` fingerprints the running software and sends targeted, non-destructive HTTP requests to confirm exploitability:

| CVE | Product | Type |
|-----|---------|------|
| CVE-2025-24813 | Apache Tomcat | Partial PUT RCE (unauthenticated) |
| CVE-2025-29927 | Next.js | Middleware auth bypass |
| CVE-2025-0282 | Ivanti Connect Secure | Stack overflow RCE |
| CVE-2024-21887 | Ivanti Connect Secure | Command injection RCE |
| CVE-2024-0012 | Palo Alto PAN-OS | Management interface auth bypass |
| CVE-2024-38856 | Apache OFBiz | Unauthenticated RCE via override_view |
| CVE-2024-45195 | Apache OFBiz | Auth bypass (direct view request) |
| CVE-2024-23897 | Jenkins | CLI arbitrary file read |
| CVE-2024-43044 | Jenkins | Agent-to-controller file read |
| CVE-2024-4040 | CrushFTP | VFS escape / unauthenticated file read |
| CVE-2024-21683 | Confluence | RCE via macro execution |
| CVE-2021-41773 | Apache HTTP 2.4.49/50 | Path traversal → LFI/RCE |
| CVE-2017-9841 | PHPUnit | `eval-stdin.php` unauthenticated RCE |
| CVE-2018-20062 | ThinkPHP | `invokefunction` RCE |
| CVE-2017-5638 | Apache Struts2 | Jakarta `Content-Type` OGNL RCE |
| CVE-2017-10271 | Oracle WebLogic | `wls-wsat` XMLDecoder RCE |
| — | Spring Boot Actuator | `heapdump` / `env` exposure (RCE / secret leak) |
| CVE-2021-3129 | Laravel Ignition | Debug-mode file-write RCE |
| CVE-2019-19781 | Citrix ADC / Gateway | Directory traversal → RCE |
| CVE-2020-5902 | F5 BIG-IP TMUI | Unauthenticated RCE (file-read proof) |
| CVE-2023-38646 | Metabase | Pre-auth RCE via leaked `setup-token` |
| CVE-2021-22205 | GitLab CE/EE | ExifTool unauthenticated RCE |
| CVE-2021-43798 | Grafana | Plugin path-traversal LFI |

These checks are individually toggleable from the scan configuration ("Check for Vulnerabilities") and exposed via `GET /api/vuln-checks`. All probes are detection-only — read-only file reads (e.g. `/etc/passwd`), benign echoed markers, or arithmetic/header-reflection proofs; no OS commands are executed and nothing is written or modified.

### Secrets & API Key Detection
- **30+ API Key Patterns** - All patterns require vendor-specific prefixes to eliminate false positives
- **Password Hash Detection** - bcrypt, SHA-512/256 crypt, Argon2, scrypt, phpass, Django PBKDF2, MySQL, MSSQL, NTLM
- **Low False-Positive Design** - Generic hex/base64 patterns removed; context-only patterns (JWT, Bearer) only trigger in secrets files
- **Path Filtering** - Skips `/sample/`, `/demo/`, `/test/`, `/docs/`, `license.txt`, `readme.*`, `changelog.*` etc.
- **Generic Credential Extraction** - Captures sensitive `KEY=VALUE` pairs (`DB_PASSWORD`, `APP_KEY`, `DATABASE_URL`, …) from `.env`/config files even without a vendor prefix
- **Full-Value Preservation** - Long keys are no longer truncated, so they can be stored and validated
- **Auto-Ingestion** - Found API keys are automatically saved and tested against vendor APIs (including from the Credentials-page URL scanner)
- **Invalid Key Cleanup** - Invalid keys are automatically deleted

**Detected API Key Types:**
| Category | Services |
|----------|----------|
| AI/LLM | OpenAI, Anthropic, HuggingFace, Replicate, Groq |
| Payment | Stripe (live/test/restricted), Square |
| Cloud | AWS (access + secret key), Azure (with AccountKey= context), GCP service account, DigitalOcean |
| Communication | Twilio (Account SID + API key), SendGrid, Mailchimp, Mailgun, Slack |
| Social | GitHub (classic + fine-grained PAT), GitLab PAT, Discord, Twitter, Twitch, Instagram |
| Database/Backend | Supabase service key, Databricks token, Cloudinary URL |
| Tunneling | ngrok API key |
| E-commerce | Shopify (access/shared/customer tokens) |
| Package Managers | npm, PyPI, RubyGems |
| Other | Sentry DSN, Firebase FCM, JWT (secrets files only) |

**Validated API Keys** (tested against vendor APIs):

| Service | Endpoint Used | Info Returned |
|---------|--------------|---------------|
| OpenAI | `/v1/models` | Available models, org ID |
| Anthropic | `/v1/messages` | Key validity |
| Stripe | `/v1/balance` | Balance, live/test mode |
| GitHub | `/user` | Username, scopes |
| GitLab | `/api/v4/user` | Username, admin status |
| HuggingFace | `/api/whoami-v2` | Username, orgs |
| SendGrid | `/v3/user/profile` | Account info |
| Groq | `/openai/v1/models` | Available models |
| Cloudflare | `/client/v4/user/tokens/verify` | Token status |
| ngrok | `/endpoints` | Active endpoints |
| Slack | `/api/auth.test` | Team, user, team ID |
| DigitalOcean | `/v2/account` | Email, status, droplet limit |
| npm | `/-/whoami` | Username |
| Google API | Geocoding API | Key validity |

### SMB Scanner
- **Share Discovery** - Find accessible SMB shares
- **Permission Testing** - Check read/write access
- **File Enumeration** - List files in accessible shares

### Telegram Manager
- **Bot Token Management** - Store and manage Telegram bot tokens
- **Message Fetching** - Retrieve messages from bot conversations with message counts
- **Media Download** - Download photos, videos, documents, and audio from messages
- **Webhook Display** - Shows active webhook URLs if configured
- **Capability Detection** - Tests read/send/webhook permissions

### API Key Manager
- **Centralized Storage** - Store all discovered API keys
- **Validity Testing** - Test keys against their respective APIs
- **Auto-Discovery** - Keys found during scans are automatically added
- **Smart Cleanup** - Invalid keys are automatically removed
- **Auto-Detect** - Unknown key? Test against all APIs to identify the service
- **Copy Button** - One-click copy for all keys
- **Filtering** - Filter by type or validity status

### Password Hash Manager
- **Auto-Ingestion** - Hashes found during scans are stored automatically
- **Hash Identification** - Name-that-hash style `/api/hashes/identify` returns candidate types with hashcat `-m` mode and John format
- **Backend-Sourced Modes** - hashcat mode + John format come from a single backend source of truth (`HASH_METADATA`)
- **Cracking** - One-click crack via **hashcat** (CPU/POCL) with **John the Ripper** fallback; background jobs with live status; bundled wordlist (override with `CRACK_WORDLIST`)
- **Export** - hashcat / John format export
- **Filtering** - By type and cracked/uncracked status

### Database Query
- **Server-Side Search** - Full-text search across URLs, titles, and server info
- **Category Filtering** - Filter by finding type
- **Boolean Filters** - Filter by vulnerability, login form, secrets
- **URL Export** - Export matching URLs to text file
- **IP Export** - Export unique IPs to text file
- **Pagination** - Configurable results per page

### System Logs
- **Error Monitoring** - Track scanner errors, warnings, and info events
- **Component Filtering** - Filter by Scanner, Watchdog, API, Database, Telegram
- **24h Error Count** - Quick overview of recent errors
- **Auto-Refresh** - Live log updates every 10 seconds
- **Log Cleanup** - Clear old logs (7+ days) or all logs

### Notifications
- **Discord Integration** - Real-time alerts for findings
- **API Key Alerts** - Found secrets included in Discord notifications

---

## Quick Start

### Docker Deployment (Recommended)

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/deepweb-scanner.git
cd deepweb-scanner

# Configure Discord webhook (optional)
echo 'DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/YOUR_WEBHOOK' > .env

# Add IP ranges to scan
cat > input/ip_ranges.txt << 'EOF'
# Add your IP ranges here
192.168.1.0-192.168.1.255
10.0.0.0/24
EOF

# Deploy with Docker
docker-compose up -d

# Access the web interface
echo "Web UI: http://localhost:3000"
echo "API Docs: http://localhost:8000/docs"
```

---

## Requirements

- **Docker** and **Docker Compose** (recommended)
- OR **Python 3.11+**, **Node.js 20+**, and **PostgreSQL 16+** (manual install)
- At least **2GB RAM**
- **Storage** for database and results

---

## Configuration

### Input File Format

Create `input/ip_ranges.txt` with your target ranges:

```txt
# Comments start with #

# IP Range (start-end)
192.168.1.0-192.168.1.255

# CIDR Notation
10.0.0.0/24
172.16.0.0/16

# Single IP
8.8.8.8
```

### Environment Variables

Create `.env` file:

```bash
# Optional: Discord webhook for alerts
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/YOUR_WEBHOOK_ID/YOUR_TOKEN
```

### Default Ports Scanned

```
80, 443, 8080, 8443, 8000, 3000, 5000, 9000, 81, 8888, 7000, 7070,
8081, 8181, 5001, 8880, 9080, 9090, 4433, 8082, 8083, 8084, 8085,
8086, 8087, 8088, 8089, 8090, 8091, 3001, 3030, 4000, 4200, 4443,
5050, 5500, 6000, 6080, 9443
```

---

## Web Interface

### Responsive Sidebar Navigation

| Section | Description |
|---------|-------------|
| **Scanner** | Main IP scanning interface |
| **SMB** | SMB share scanner |
| **Telegram** | Telegram bot token management + media |
| **Database** | Search and export findings |
| **API Keys** | Manage discovered API keys |
| **Hashes** | Password hash management |
| **Logs** | System error and event monitoring |

### Scanner Features

1. **Start/Stop Scan** - Control scanning with real-time progress
2. **Target Modes** - Scan from an input file, an IP range / CIDR, or a list of single IPs
3. **Vuln Check Selection** - Tick which active CVE probes (WordPress, Struts2, Citrix, …) run
4. **Live Statistics** - IPs scanned, sites found, open directories, sensitive files
5. **Result Filtering** - Filter by: All, Open Directories, Login Pages, Sensitive Files, Vulnerabilities
6. **Export** - JSON and CSV export options

### API Key Manager Features

1. **Add Keys Manually** - Select type, paste key, add optional name/notes
2. **Auto-Discovery** - Keys found during scans appear automatically
3. **Test Keys** - Click "Test" to validate against the service's API
4. **Copy Keys** - Copy any key to clipboard
5. **Delete Keys** - Remove unwanted keys
6. **Filter** - By type (OpenAI, Stripe, etc.) or status (Valid, Invalid, Untested)

---

## API Endpoints

### Scan Control
```bash
# Check scan status
curl http://localhost:8000/api/scan/status

# Start scan
curl -X POST http://localhost:8000/api/scan/start \
  -H "Content-Type: application/json" \
  -d '{"input_file": "/app/input/ip_ranges.txt", "threads": 100}'

# Stop scan
curl -X POST http://localhost:8000/api/scan/stop
```

### Results
```bash
# Get findings
curl http://localhost:8000/api/results

# Filter by category
curl "http://localhost:8000/api/results?category=config"

# Search findings
curl "http://localhost:8000/api/results?search=ubiquiti&limit=50"
```

### System Logs
```bash
# Get logs
curl http://localhost:8000/api/logs

# Filter by level/component
curl "http://localhost:8000/api/logs?level=ERROR&component=SCANNER"

# Clear old logs
curl -X DELETE "http://localhost:8000/api/logs?older_than_days=7"
```

### API Keys
```bash
# List all API keys
curl http://localhost:8000/api/apikeys

# Add new key
curl -X POST http://localhost:8000/api/apikeys/add \
  -H "Content-Type: application/json" \
  -d '{"key_type": "openai", "key_value": "sk-...", "key_name": "My Key"}'

# Test a key
curl -X POST http://localhost:8000/api/apikeys/1/test

# Delete a key
curl -X DELETE http://localhost:8000/api/apikeys/1
```
### Telegram
```bash
# List tokens (includes message counts)
curl http://localhost:8000/api/telegram/tokens

# Add token
curl -X POST http://localhost:8000/api/telegram/tokens/add \
  -H "Content-Type: application/json" \
  -d '{"token": "123456789:ABC..."}'

# Fetch messages
curl -X POST http://localhost:8000/api/telegram/tokens/1/fetch

# Download media from a message
curl -X POST http://localhost:8000/api/telegram/messages/1/download
```

### Vuln Checks & Hashes
```bash
# List selectable active vuln checks
curl http://localhost:8000/api/vuln-checks

# Start a scan of single IPs with a subset of vuln checks
curl -X POST http://localhost:8000/api/scan/start \
  -H "Content-Type: application/json" \
  -d '{"single_ips": "1.2.3.4, 5.6.7.8", "vuln_checks": ["wordpress", "struts2"]}'

# Identify a hash (type + hashcat mode + John format)
curl -X POST http://localhost:8000/api/hashes/identify \
  -H "Content-Type: application/json" -d '{"hash": "$2y$10$..."}'

# Start a background crack job, then poll status
curl -X POST http://localhost:8000/api/hashes/1/crack-start -H "Content-Type: application/json" -d '{}'
curl http://localhost:8000/api/hashes/1/crack-status
```

### Credentials
```bash
# Fetch a URL and scan it for secrets (ingests + validates found API keys)
curl -X POST http://localhost:8000/api/credentials/scan-url \
  -H "Content-Type: application/json" -d '{"url": "http://target/.env"}'
```

---

## Project Structure

```
deepweb-scanner/
├── backend/
│   ├── scanner.py           # Core scanner: IP/port scanning, secrets, CVE version checks, directory crawler, fingerprinting
│   ├── cve_prober.py        # Active CVE probes: targeted, non-destructive RCE/LFI detection
│   ├── api.py               # FastAPI REST API
│   ├── database.py          # PostgreSQL persistence with connection pooling
│   ├── api_key_tester.py    # API key validation against vendor endpoints
│   ├── hash_identifier.py   # Hash identification (type + hashcat mode + John format)
│   ├── cracker.py           # Background hash cracking (hashcat / John) with status tracking
│   ├── telegram_manager.py  # Telegram bot management + media download
│   ├── smb_scanner.py       # SMB share scanning
│   ├── migrate_to_postgres.py # Database migration script
│   ├── wordlists/           # Bundled cracking wordlist(s)
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/                # Vite + React + Tailwind (PostCSS)
│   ├── index.html           # Vite entry (project root)
│   ├── src/
│   │   ├── main.jsx         # React entry
│   │   ├── index.css        # Tailwind + refined-dark design system
│   │   ├── App.jsx          # App shell + Scanner + Vulns + Credentials views
│   │   ├── APIKeyManager.jsx # API key management UI
│   │   ├── TelegramManager.jsx # Telegram messages + media download
│   │   ├── DatabaseQuery.jsx # Database search + URL/IP export
│   │   ├── SMBScanner.jsx
│   │   ├── PasswordHashManager.jsx # Hash management, identify + crack
│   │   └── LogViewer.jsx    # System logs dashboard
│   ├── vite.config.js
│   ├── tailwind.config.js
│   ├── postcss.config.js
│   ├── nginx.conf
│   ├── Dockerfile
│   └── package.json
├── input/
│   └── ip_ranges.txt        # Target IP ranges
├── results/                 # JSON scan results
├── screenshots/             # Automated screenshots
├── media/
│   └── telegram/            # Downloaded Telegram media files
├── docker-compose.yml
└── README.md
```

---

## Development

### Manual Installation

**PostgreSQL:**
```bash
# Install and start PostgreSQL
sudo apt install postgresql postgresql-contrib
sudo systemctl start postgresql

# Create database and user
sudo -u postgres psql -c "CREATE USER scanner WITH PASSWORD 'scanner_secret_2024';"
sudo -u postgres psql -c "CREATE DATABASE deepweb_scanner OWNER scanner;"
```

**Backend:**
```bash
cd backend
pip install -r requirements.txt
playwright install chromium
playwright install-deps chromium

export DATABASE_URL="postgresql://scanner:scanner_secret_2024@localhost:5432/deepweb_scanner"
export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/YOUR_WEBHOOK"
python migrate_to_postgres.py  # Initialize database schema
python api.py
```

**Frontend (Vite):**
```bash
cd frontend
npm install
npm run dev      # dev server on :3000 (proxies /api and /ws to the backend)
npm run build    # production build → frontend/build (served by nginx in Docker)
```

> **Note:** Optional cracking uses `hashcat` + `john` and the POCL OpenCL CPU backend. The Docker image installs these automatically; for a manual install add `hashcat`, `john`, and `pocl-opencl-icd`.

### Logs

```bash
# Backend logs
docker logs -f deepweb-scanner-backend

# Frontend logs
docker logs -f deepweb-scanner-frontend

# Database logs
docker logs -f deepweb-scanner-db
```

---

## Security & Legal

### Important Notice

**This tool is intended for authorized security testing only.**

- Use on systems you own or have explicit permission to test
- Use for security research in controlled environments
- Follow responsible disclosure practices
- **DO NOT** use for unauthorized scanning
- **DO NOT** use for illegal activities
- **DO NOT** scan systems without permission

### Legal Considerations

- Unauthorized port scanning may be **illegal** in your jurisdiction
- Always obtain **written permission** before scanning
- Comply with local laws and regulations
- Use responsibly and ethically

---

## License

MIT License - See [LICENSE](LICENSE) file for details

**Use at your own risk. No warranties provided.**

---

## Acknowledgments

- Built with [FastAPI](https://fastapi.tiangolo.com/)
- UI powered by [React](https://reactjs.org/)
- Screenshots via [Playwright](https://playwright.dev/)
- Containerized with [Docker](https://www.docker.com/)

---

<div align="center">

**Web UI:** http://localhost:3000 | **API Docs:** http://localhost:8000/docs

</div>
