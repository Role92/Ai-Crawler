# Deep Web Scanner

Advanced IP range scanner for discovering open directories and sensitive files.

## Quick Start

```bash
# 1. Configure Discord webhook
nano .env

# 2. Add IP ranges
nano input/ip_ranges.txt

# 3. Deploy
docker-compose up -d

# 4. Access
# Web UI: http://localhost:3000
# API: http://localhost:8000/docs
```

## Features

- Web Interface - Real-time monitoring dashboard
- File-based Input - Scan multiple ranges from input file
- Multiple Formats - Range, CIDR, Single IP
- Directory Detection - Identifies open directories
- Smart Crawling - Finds sensitive files recursively
- Auto Screenshots - Only for directory listings
- Discord Alerts - Real-time notifications
- Docker Deploy - One-command deployment

## Manual Installation

```bash
# Backend
cd backend
pip install -r requirements.txt
playwright install chromium
playwright install-deps chromium

export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/YOUR_WEBHOOK"
python api.py

# Frontend (in another terminal)
cd frontend
npm install
npm start
```

## Input File Format

```
# Lines starting with # are comments

# IP Range
192.168.1.0-192.168.1.255

# CIDR Notation
10.0.0.0/24

# Single IP
172.16.0.1
```

## Legal Notice

This tool is for authorized security testing only.
Unauthorized scanning may be illegal in your jurisdiction.

## License

MIT License - Use at your own risk
