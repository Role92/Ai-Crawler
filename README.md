# 🌐 Deep Web Scanner

<div align="center">

**Advanced IP Range Scanner for Security Research**

[![Docker](https://img.shields.io/badge/docker-%230db7ed.svg?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com/)
[![Python](https://img.shields.io/badge/python-3.11+-blue.svg?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![React](https://img.shields.io/badge/react-%2320232a.svg?style=for-the-badge&logo=react&logoColor=%2361DAFB)](https://reactjs.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-005571?style=for-the-badge&logo=fastapi)](https://fastapi.tiangolo.com/)

</div>

---

## ✨ Features

### 🔍 **Intelligent Scanning**
- **Multi-Format Input** - IP ranges, CIDR notation, single IPs
- **Randomized Scanning** - Avoids predictable patterns
- **Multi-Port Support** - Scan multiple ports simultaneously
- **Real-time Progress** - Live IP range and scan statistics

### 🎯 **Advanced Detection**
- **Directory Listings** - Automatically detects open directories
- **Sensitive Files** - Config files, backups, credentials, keys
- **Malicious Files** - Shells, backdoors, exploits detection
- **Default Credentials** - Tests common login combinations
- **Secrets Scanner** - Finds API keys, tokens, database credentials
- **Vulnerability Detection** - Checks for known CVEs

### 💾 **Data Persistence**
- **SQLite Database** - All findings stored persistently
- **Survives Restarts** - Data retained after page refresh
- **Export Ready** - JSON format for easy processing

### 🎨 **Modern Web Interface**
- **Real-time Dashboard** - Live scan statistics
- **WebSocket Updates** - Instant finding notifications
- **Category Filtering** - Filter by file type or category
- **Responsive Design** - Works on all screen sizes

### 📸 **Automated Screenshots**
- **Visual Evidence** - Screenshots of directory listings
- **Playwright Integration** - Headless browser automation

### 🔔 **Notifications**
- **Discord Integration** - Real-time alerts for findings
- **Customizable Webhooks** - Send alerts anywhere

---

## 🚀 Quick Start

### One-Line Deployment

```bash
curl -fsSL https://raw.githubusercontent.com/YOUR_USERNAME/deepweb-scanner/main/deploy.sh | bash
```

Or use the deployment script:

```bash
./deploy.sh
```

### Manual Deployment

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/deepweb-scanner.git
cd deepweb-scanner

# 2. Configure Discord webhook (optional)
echo 'DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/YOUR_WEBHOOK' > .env

# 3. Add IP ranges to scan
cat > input/ip_ranges.txt << 'EOF'
# Add your IP ranges here
192.168.1.0-192.168.1.255
10.0.0.0/24
EOF

# 4. Deploy with Docker
docker-compose up -d

# 5. Access the web interface
echo "Web UI: http://localhost:3000"
echo "API Docs: http://localhost:8000/docs"
```

---

## 📋 Requirements

- **Docker** and **Docker Compose** (recommended)
- OR **Python 3.11+** and **Node.js 18+** (manual install)
- At least **2GB RAM**
- **Storage** for database and results

---

## 🛠️ Configuration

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

### Scan Configuration

Default ports scanned: `80, 443, 8080, 8081, 3000, 3128, 5000, 8443, 4434`

Modify in web interface or `docker-compose.yml`

---

## 📊 What It Finds

### 🗂️ **File Categories**

| Category | Description | Examples |
|----------|-------------|----------|
| **Config** | Configuration files | `.env`, `config.php`, `web.config` |
| **Credentials** | Password files | `passwords.txt`, `.htpasswd`, `users.txt` |
| **Backups** | Backup archives | `.sql`, `.zip`, `.tar.gz`, `backup/` |
| **Sensitive** | Private keys & certs | `id_rsa`, `.pem`, `.key`, `.pfx` |
| **Upload** | File upload endpoints | `upload.php`, `uploader.aspx` |
| **Malicious** | Potential threats | Webshells, backdoors, exploits |
| **Source Code** | Exposed code | `.git`, `.env`, `package.json` |

### 🔐 **Security Checks**

- ✅ **Default Credentials** - Tests 50+ common username/password combinations
- ✅ **CVE Detection** - Checks Apache, Nginx, IIS, Tomcat for known vulnerabilities
- ✅ **Secrets Scanning** - Finds API keys, tokens, database URLs in files
- ✅ **Login Forms** - Detects authentication pages

### 📦 **Secret Types Detected**

- Telegram Bot Tokens
- AWS Access Keys
- GitHub Personal Access Tokens
- Slack Tokens
- Stripe API Keys
- Google API Keys
- Discord Webhooks/Tokens
- SSH Private Keys
- Database Connection Strings (MySQL, PostgreSQL, MongoDB, Redis)

---

## 🖥️ Usage

### Web Interface

1. **Start Scan**
   - Navigate to http://localhost:3000
   - Click "Start Scan"
   - Monitor real-time progress

2. **View Results**
   - Filter by category
   - Click on findings for details
   - Results persist after refresh

3. **Stop Scan**
   - Click "Stop Scan" to halt scanning
   - Partial results are saved

### API Endpoints

```bash
# Check scan status
curl http://localhost:8000/api/scan/status

# Get findings
curl http://localhost:8000/api/results

# Filter by category
curl http://localhost:8000/api/results?category=config

# Start scan
curl -X POST http://localhost:8000/api/scan/start \
  -H "Content-Type: application/json" \
  -d '{"input_file": "/app/input/ip_ranges.txt", "threads": 50}'

# Stop scan
curl -X POST http://localhost:8000/api/scan/stop
```

---

## 📁 Project Structure

```
deepweb-scanner/
├── backend/
│   ├── scanner.py          # Core scanning logic
│   ├── api.py             # FastAPI REST API
│   ├── database.py        # SQLite persistence
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   └── App.jsx        # React UI
│   ├── Dockerfile
│   └── package.json
├── input/
│   └── ip_ranges.txt      # Target IP ranges
├── data/
│   └── scanner.db         # SQLite database (auto-created)
├── results/               # JSON scan results
├── screenshots/           # Automated screenshots
├── docker-compose.yml
├── deploy.sh             # Automated deployment script
└── README.md
```

---

## 🔧 Development

### Manual Installation

**Backend:**
```bash
cd backend
pip install -r requirements.txt
playwright install chromium
playwright install-deps chromium

export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/YOUR_WEBHOOK"
python api.py
```

**Frontend:**
```bash
cd frontend
npm install
npm start
```

### Database

- **Location:** `data/scanner.db`
- **Type:** SQLite with WAL mode
- **Schema:** Findings, scan stats, sessions
- **Persistence:** Survives container restarts

### Logs

```bash
# Backend logs
docker logs -f deepweb-scanner-backend

# Frontend logs
docker logs -f deepweb-scanner-frontend
```

---

## 🛡️ Security & Legal

### ⚠️ Important Notice

**This tool is intended for authorized security testing only.**

- ✅ **DO** use on systems you own or have explicit permission to test
- ✅ **DO** use for security research in controlled environments
- ✅ **DO** follow responsible disclosure practices
- ❌ **DO NOT** use for unauthorized scanning
- ❌ **DO NOT** use for illegal activities
- ❌ **DO NOT** scan systems without permission

### Legal Considerations

- Unauthorized port scanning may be **illegal** in your jurisdiction
- Always obtain **written permission** before scanning
- Comply with local laws and regulations
- Use responsibly and ethically

---

## 🤝 Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

---

## 📝 License

MIT License - See [LICENSE](LICENSE) file for details

**Use at your own risk. No warranties provided.**

---

## 🙏 Acknowledgments

- Built with [FastAPI](https://fastapi.tiangolo.com/)
- UI powered by [React](https://reactjs.org/)
- Screenshots via [Playwright](https://playwright.dev/)
- Containerized with [Docker](https://www.docker.com/)

---

## 📞 Support

- **Issues:** [GitHub Issues](https://github.com/YOUR_USERNAME/deepweb-scanner/issues)
- **Documentation:** [Wiki](https://github.com/YOUR_USERNAME/deepweb-scanner/wiki)

---

<div align="center">

**⭐ Star this repo if you find it useful!**

Made with ❤️ for the security research community

</div>
