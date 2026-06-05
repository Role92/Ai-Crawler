from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import List, Optional
import asyncio
import json
import os
from scanner import DeepWebScanner, AsyncDeepWebScanner, HASHCAT_MODES, JOHN_FORMATS, HASH_METADATA
from hash_identifier import identify_hash
import cracker
from database import db
from telegram_manager import telegram_manager
from smb_scanner import SMBScanner
import threading
import time
from datetime import datetime, timedelta

API_DESCRIPTION = """
**Ai-Crawler** is an offensive reconnaissance and secret-discovery platform.

This API drives the scanner and exposes the loot it collects. Functionality is grouped by tag:

* **Scanner** — start/stop async web scans over IP ranges, single IPs or range files; live status + health heartbeat.
* **Results** — discovered web services, directory listings, git exposures and secret findings.
* **Credentials** — extracted credential pairs and config files, with export helpers.
* **Logs** — backend scanner/error logs.
* **Telegram** — bot-token validation, message harvesting and the live feed/monitor.
* **SMB** — SMB share enumeration scans.
* **API Keys** — auto-discovered API keys: storage, validity testing and provider auto-detection.
* **Hashes** — captured password hashes: identification, hashcat/John metadata and cracking jobs.
* **Nuclei** — custom Nuclei templates and on-demand template scans.

A WebSocket at `/ws` streams live `stats`, `result` and `scanner_health` events.

> **Authorized use only.** Operate exclusively against systems you are explicitly permitted to test.
"""

# OpenAPI tag metadata — controls the section ordering and descriptions shown
# in the Swagger UI (/docs) and ReDoc (/redoc).
OPENAPI_TAGS = [
    {"name": "Scanner", "description": "Start, stop and monitor web reconnaissance scans."},
    {"name": "Results", "description": "Discovered services, directory listings, git exposures and secrets."},
    {"name": "Credentials", "description": "Extracted credential pairs and config files, plus export."},
    {"name": "Logs", "description": "Backend scanner and error logs."},
    {"name": "Telegram", "description": "Bot-token validation, message harvesting, media download and live feed."},
    {"name": "SMB", "description": "SMB share enumeration scans."},
    {"name": "API Keys", "description": "Auto-discovered API keys: storage, validity testing, auto-detection."},
    {"name": "Hashes", "description": "Captured password hashes: identification, metadata and cracking."},
    {"name": "Nuclei", "description": "Custom Nuclei templates and on-demand scans."},
]

app = FastAPI(
    title="Ai-Crawler API",
    description=API_DESCRIPTION,
    version="3.0.0",
    openapi_tags=OPENAPI_TAGS,
    docs_url="/docs",
    redoc_url="/redoc",
    contact={"name": "Ai-Crawler"},
    license_info={"name": "For authorized security testing only"},
)

# Mount media directory for serving downloaded telegram media
media_dir = os.path.join(os.path.dirname(__file__), 'media')
os.makedirs(media_dir, exist_ok=True)
app.mount("/media", StaticFiles(directory=media_dir), name="media")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Compress JSON responses (e.g. /api/results) above 1 KB; large nested finding
# payloads shrink dramatically over the wire.
app.add_middleware(GZipMiddleware, minimum_size=1024)

class ScanConfig(BaseModel):
    ip_range: Optional[str] = None
    single_ips: Optional[str] = None  # comma/whitespace separated individual IPs
    input_file: Optional[str] = None
    ports: List[int] = [80, 443, 8080, 8081, 3000, 3128, 5000, 8443, 4434]
    threads: int = 50
    # Which active vuln probes to run: None = all, [] = none, list = subset.
    vuln_checks: Optional[List[str]] = None
    async_mode: bool = True  # Use async scanner by default (5-10x faster)

active_scanner = None
active_smb_scanner = None
active_connections: List[WebSocket] = []
last_stats_update = 0

# Watchdog state
watchdog_enabled = False
watchdog_thread = None
last_ip_tracked = None
last_ip_timestamp = None
last_total_scanned = 0
last_activity_timestamp = None
scan_config_backup = None

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_connections.append(websocket)
    try:
        while True:
            data = await websocket.receive_text()
    except WebSocketDisconnect:
        active_connections.remove(websocket)

async def send_update(message: dict):
    for connection in active_connections:
        try:
            await connection.send_json(message)
        except:
            pass

def send_update_sync(message: dict):
    """Synchronous wrapper to send updates from non-async contexts"""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            # Schedule the coroutine to run in the existing event loop
            asyncio.ensure_future(send_update(message))
        else:
            loop.run_until_complete(send_update(message))
    except RuntimeError:
        # No event loop running, create a new one
        try:
            asyncio.run(send_update(message))
        except RuntimeError:
            # If we still can't run it, just skip this update
            pass

def watchdog_monitor():
    """Monitor scanner for stuck state and restart if necessary"""
    global active_scanner, last_ip_tracked, last_ip_timestamp, watchdog_enabled, scan_config_backup
    global last_total_scanned, last_activity_timestamp

    print("[WATCHDOG] Started monitoring scanner")
    ip_stuck_timeout = timedelta(minutes=15)  # Max time on single IP
    activity_stuck_timeout = timedelta(minutes=10)  # Max time without any scan progress

    while watchdog_enabled:
        try:
            time.sleep(30)  # Check every 30 seconds for faster response

            if not active_scanner or not active_scanner.running:
                print("[WATCHDOG] Scanner not running, monitoring paused")
                continue

            current_ip = active_scanner.stats.get('current_ip')
            current_total = active_scanner.stats.get('total_scanned', 0)

            # Check if scan count is progressing (activity check)
            if current_total != last_total_scanned:
                last_total_scanned = current_total
                last_activity_timestamp = datetime.now()
            else:
                # No progress, check how long
                if last_activity_timestamp is None:
                    last_activity_timestamp = datetime.now()
                else:
                    time_inactive = datetime.now() - last_activity_timestamp
                    if time_inactive > activity_stuck_timeout:
                        print(f"[WATCHDOG] Scanner inactive for {time_inactive} (no scan progress)")
                        print(f"[WATCHDOG] Current IP: {current_ip}, Total scanned: {current_total}")
                        send_update_sync({'type': 'scanner_health', 'data': {
                            'event': 'restart',
                            'reason': f'No scan progress for {int(time_inactive.total_seconds())}s',
                            'current_ip': current_ip,
                        }})
                        _restart_scanner()
                        continue

            if not current_ip:
                continue

            # Check if IP changed
            if current_ip != last_ip_tracked:
                last_ip_tracked = current_ip
                last_ip_timestamp = datetime.now()
            else:
                # Same IP, check how long
                if last_ip_timestamp is None:
                    last_ip_timestamp = datetime.now()
                    continue
                time_stuck = datetime.now() - last_ip_timestamp

                if time_stuck > ip_stuck_timeout:
                    print(f"[WATCHDOG] Scanner stuck on {current_ip} for {time_stuck}")
                    send_update_sync({'type': 'scanner_health', 'data': {
                        'event': 'restart',
                        'reason': f'Stuck on {current_ip} for {int(time_stuck.total_seconds())}s',
                        'current_ip': current_ip,
                    }})
                    _restart_scanner()

        except Exception as e:
            print(f"[WATCHDOG] Error: {e}")

    print("[WATCHDOG] Stopped monitoring")


def _restart_scanner():
    """Helper function to restart the scanner"""
    global active_scanner, last_ip_tracked, last_ip_timestamp, last_total_scanned, last_activity_timestamp

    print("[WATCHDOG] Restarting scanner...")

    # Stop current scanner
    try:
        active_scanner.stop()
    except:
        pass
    time.sleep(5)

    # Restart with same config
    if scan_config_backup:
        print(f"[WATCHDOG] Restarting scan with config: {scan_config_backup}")

        # Use async or sync scanner based on config
        if scan_config_backup.get('async_mode', True):
            active_scanner = AsyncDeepWebScanner(
                ports=scan_config_backup['ports'],
                callback=scanner_callback,
                max_concurrent=scan_config_backup['threads'],
                vuln_checks=scan_config_backup.get('vuln_checks')
            )
        else:
            active_scanner = DeepWebScanner(
                ports=scan_config_backup['ports'],
                callback=scanner_callback
            )
        active_scanner.running = True

        def run_scan():
            try:
                if scan_config_backup.get('single_ips'):
                    _scan_single_ips(active_scanner, scan_config_backup['single_ips'],
                                     scan_config_backup['threads'])
                elif scan_config_backup.get('input_file'):
                    active_scanner.scan_from_file(
                        scan_config_backup['input_file'],
                        max_workers=scan_config_backup['threads']
                    )
                elif scan_config_backup.get('ip_range'):
                    active_scanner.scan_ip_range(
                        scan_config_backup['ip_range'],
                        max_workers=scan_config_backup['threads']
                    )
            except Exception as e:
                db.log_error('WATCHDOG', f'Scanner thread crashed: {str(e)}',
                            error_type=type(e).__name__)
                print(f"[WATCHDOG ERROR] Scanner thread crashed: {e}")

        thread = threading.Thread(target=run_scan, daemon=True)
        thread.start()

        # Reset tracking
        last_ip_tracked = None
        last_ip_timestamp = datetime.now()
        last_total_scanned = 0
        last_activity_timestamp = datetime.now()

        print("[WATCHDOG] Scanner restarted successfully")


def scanner_callback(data):
    global last_stats_update

    # Throttle stats updates to max once per second
    if data['type'] == 'stats':
        current_time = time.time()
        if current_time - last_stats_update < 1.0:
            return  # Skip this update
        last_stats_update = current_time

    # Deep copy data to avoid "Set changed size during iteration" when
    # json.dumps serializes while another thread/coroutine mutates stats
    import copy
    try:
        safe_data = copy.deepcopy(data)
    except Exception:
        safe_data = {'type': data.get('type', 'stats'), 'data': {}}

    send_update_sync(safe_data)

def _scan_single_ips(scanner, single_ips: str, threads: int):
    """Scan a list of individual IPs (comma/whitespace separated). Each IP is
    handed to scan_ip_range, whose parser treats a lone address as a /32."""
    import re as _re
    ips = [x.strip() for x in _re.split(r'[\s,]+', single_ips) if x.strip()]
    print(f"[SCAN] Scanning {len(ips)} single IP target(s)")
    for ip in ips:
        if not scanner.running:
            break
        scanner.scan_ip_range(ip, max_workers=threads)


@app.get("/api/vuln-checks", summary="Get vuln checks", tags=["Scanner"])
async def get_vuln_checks():
    """List the selectable active vuln checks (id + label) for the scan UI."""
    from cve_prober import available_checks
    return {"checks": available_checks()}


@app.post("/api/scan/start", summary="Start scan", tags=["Scanner"])
async def start_scan(config: ScanConfig):
    global active_scanner, watchdog_enabled, watchdog_thread, scan_config_backup, last_ip_timestamp

    if active_scanner and active_scanner.running:
        return {"error": "Scan already running"}

    # Backup config for watchdog restart
    scan_config_backup = {
        'ip_range': config.ip_range,
        'single_ips': config.single_ips,
        'input_file': config.input_file,
        'ports': config.ports,
        'threads': config.threads,
        'vuln_checks': config.vuln_checks,
        'async_mode': config.async_mode
    }

    # Use async scanner by default (5-10x faster)
    if config.async_mode:
        print("[SCAN] Using AsyncDeepWebScanner (high-performance mode)")
        active_scanner = AsyncDeepWebScanner(
            ports=config.ports,
            callback=scanner_callback,
            max_concurrent=config.threads,
            vuln_checks=config.vuln_checks
        )
    else:
        print("[SCAN] Using DeepWebScanner (synchronous mode)")
        active_scanner = DeepWebScanner(
            ports=config.ports,
            callback=scanner_callback
        )
    active_scanner.running = True

    def run_scan():
        try:
            db.log_info('SCANNER', f'Scan started with {config.threads} threads')
            if config.single_ips:
                _scan_single_ips(active_scanner, config.single_ips, config.threads)
            elif config.input_file:
                active_scanner.scan_from_file(config.input_file, max_workers=config.threads)
            elif config.ip_range:
                active_scanner.scan_ip_range(config.ip_range, max_workers=config.threads)
        except Exception as e:
            db.log_error('SCANNER', f'Scanner thread crashed: {str(e)}',
                        error_type=type(e).__name__)
            print(f"[SCANNER ERROR] Thread crashed: {e}")

    thread = threading.Thread(target=run_scan, daemon=True)
    thread.start()

    # Start watchdog if not already running
    global watchdog_enabled, last_ip_timestamp, last_ip_tracked, last_total_scanned, last_activity_timestamp
    if not watchdog_enabled:
        watchdog_enabled = True
        last_ip_timestamp = datetime.now()
        last_ip_tracked = None
        last_total_scanned = 0
        last_activity_timestamp = datetime.now()
        watchdog_thread = threading.Thread(target=watchdog_monitor, daemon=True)
        watchdog_thread.start()
        print("[WATCHDOG] Enabled for this scan")

    return {"status": "started", "async_mode": config.async_mode}

@app.post("/api/scan/stop", summary="Stop scan", tags=["Scanner"])
async def stop_scan():
    global active_scanner, watchdog_enabled
    if active_scanner:
        active_scanner.stop()
    # Disable watchdog when manually stopping
    watchdog_enabled = False
    print("[WATCHDOG] Disabled (manual stop)")
    return {"status": "stopped"}

@app.get("/api/scan/status", summary="Get status", tags=["Scanner"])
async def get_status():
    if active_scanner:
        stats = active_scanner.stats
        last = stats.get('last_activity')
        idle = (time.time() - last) if last else None
        # "stalled" = running but no completed unit of work for a while. Surfaced
        # so the UI can show a warning (and the user can restart) without waiting
        # for the watchdog's longer restart timeout.
        stalled = bool(active_scanner.running and idle is not None and idle > 120)
        return {
            "running": active_scanner.running,
            "stats": stats,
            "results_count": len(active_scanner.results),
            "health": {
                "last_activity": last,
                "seconds_since_activity": round(idle, 1) if idle is not None else None,
                "stalled": stalled,
                "watchdog_enabled": watchdog_enabled,
            },
        }
    return {"running": False}

@app.get("/api/results", summary="Get results", tags=["Results"])
async def get_results(
    limit: Optional[int] = Query(None, description="Limit number of results"),
    offset: int = Query(0, description="Offset for pagination"),
    category: Optional[str] = Query(None, description="Filter by category"),
    search: Optional[str] = Query(None, description="Search in URL, title, server info")
):
    # Get findings from database with optional search filter
    findings = db.get_all_findings(limit=limit, offset=offset, category=category, search=search)
    total_count = db.get_findings_count(category=category, search=search)
    categories_summary = db.get_categories_summary()

    return {
        "results": findings,
        "total": total_count,
        "categories": categories_summary
    }

@app.delete("/api/results", summary="Clear results", tags=["Results"])
async def clear_results():
    """Clear all findings from database"""
    db.clear_findings()
    return {"status": "cleared"}

# Credentials Endpoints

@app.get("/api/credentials", summary="Get credentials", tags=["Credentials"])
async def get_credentials():
    """Return default creds found + all saved config/credential files."""
    creds = db.get_credentials()
    config_files = db.get_config_files(limit=500)
    return {
        "credentials": creds,
        "config_files": config_files,
        "total_credentials": len(creds),
        "total_config_files": len(config_files),
    }

@app.get("/api/credentials/export", summary="Export credentials", tags=["Credentials"])
async def export_credentials(kind: str = Query("passwords")):
    """Export found credentials as a plaintext userlist or passwordlist (one per
    line) for use with cracking / spraying tools. Aggregates from default
    credentials, password-hash usernames + cracked plaintexts, and config-file
    secrets (env credential pairs + DB connection strings)."""
    import re as _re
    from fastapi.responses import PlainTextResponse

    kind = (kind or "passwords").lower()
    if kind not in ("usernames", "passwords"):
        return {"success": False, "error": "kind must be 'usernames' or 'passwords'"}

    users, passwords = set(), set()

    def add(target, v):
        v = (v or "").strip()
        if v and len(v) <= 256:
            target.add(v)

    USER_HINT = ('username', 'user', 'login', 'uid', 'account', 'mail_user', 'smtp_user', 'db_user')
    PASS_HINT = ('password', 'passwd', 'pass', 'pwd', 'secret', 'token', 'key', 'auth', 'credential')

    # 1) Default credentials attached to findings.
    for c in db.get_credentials():
        cred = c.get('credentials')
        items = cred if isinstance(cred, list) else ([cred] if isinstance(cred, dict) else [])
        for it in items:
            if isinstance(it, dict):
                add(users, it.get('username'))
                add(passwords, it.get('password'))

    # 2) Password hashes: usernames + cracked plaintexts.
    for h in db.get_password_hashes():
        add(users, h.get('username'))
        if h.get('is_cracked') and h.get('plaintext'):
            add(passwords, h.get('plaintext'))

    # 3) Config-file secrets: env credential pairs + DB connection strings.
    for cf in db.get_config_files(limit=1000):
        secrets = cf.get('secrets') or {}
        findings = secrets.get('findings') if isinstance(secrets, dict) else None
        for f in (findings or []):
            ftype = f.get('type')
            val = f.get('full_value') or f.get('value') or ''
            key = (f.get('key') or '').lower()
            if ftype == 'env_credential':
                if any(hk in key for hk in USER_HINT):
                    add(users, val)
                else:
                    add(passwords, val)
            elif ftype == 'database_connection_string':
                m = _re.search(r'://([^:/@\s]+):([^@/\s]+)@', val)
                if m:
                    add(users, m.group(1))
                    add(passwords, m.group(2))

    data = sorted(users if kind == 'usernames' else passwords, key=str.lower)
    body = "\n".join(data) + ("\n" if data else "")
    return PlainTextResponse(
        body,
        headers={"Content-Disposition": f'attachment; filename="{kind}.txt"'},
    )


@app.post("/api/credentials/scan-url", summary="Scan url for credentials", tags=["Credentials"])
async def scan_url_for_credentials(request: Request):
    """Fetch a URL and scan it for credentials, API keys, hashes, and secrets."""
    body = await request.json()
    url = body.get('url', '').strip()
    if not url:
        return {"success": False, "error": "No URL provided"}
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    import requests as req
    from scanner import scan_text_for_secrets, extract_credential_pairs, ingest_secret_findings
    from urllib.parse import urlparse

    try:
        resp = req.get(url, timeout=15, verify=False,
                       headers={'User-Agent': 'Mozilla/5.0'}, allow_redirects=True)
        content = resp.text
        status  = resp.status_code
    except Exception as e:
        return {"success": False, "error": str(e)}

    filename = urlparse(url).path.split('/')[-1] or 'index'
    host = urlparse(url).netloc

    # Scan the content we already fetched (no extension gating / re-fetch). This
    # catches vendor-prefixed secrets AND generic env/config credential pairs
    # (DB_PASSWORD=…, APP_KEY=…) that the vendor-only matcher would miss.
    scan_text = content[:1024 * 1024]
    findings = scan_text_for_secrets(scan_text, url, filename)
    seen = {(f.get('type'), f.get('full_value') or f.get('value')) for f in findings}
    for f in extract_credential_pairs(scan_text, url):
        key = (f.get('type'), f.get('full_value') or f.get('value'))
        if key not in seen:
            seen.add(key)
            findings.append(f)

    secrets = {'findings': findings, 'total_secrets': len(findings)} if findings else {}

    ingested = {'api_keys': 0, 'hashes': 0, 'telegram': 0}
    if findings:
        # Persist to config_files for display + ingest secrets (validates API
        # keys, stores hashes/telegram tokens).
        db.save_config_file(url=url, filename=filename, category='config',
                            source_host=host, content=content, secrets=secrets)
        ingested = ingest_secret_findings(secrets, url)

    return {
        "success": True,
        "url": url,
        "status_code": status,
        "content_length": len(content),
        "content_preview": content[:5000],
        "secrets": secrets,
        "ingested": ingested,
    }

@app.delete("/api/credentials/config-files", summary="Clear config files", tags=["Credentials"])
async def clear_config_files():
    try:
        with db._get_connection() as conn:
            conn.cursor().execute("DELETE FROM config_files")
            conn.commit()
        return {"status": "cleared"}
    except Exception as e:
        return {"status": "error", "detail": str(e)}

# System Logs Endpoints

@app.get("/api/logs", summary="Get logs", tags=["Logs"])
async def get_logs(
    level: Optional[str] = Query(None, description="Filter by log level (ERROR, WARNING, INFO)"),
    component: Optional[str] = Query(None, description="Filter by component"),
    limit: int = Query(100, description="Limit number of results"),
    offset: int = Query(0, description="Offset for pagination")
):
    """Get system logs with optional filtering"""
    logs = db.get_logs(level=level, component=component, limit=limit, offset=offset)
    total = db.get_logs_count(level=level, component=component)
    summary = db.get_logs_summary()

    return {
        "logs": logs,
        "total": total,
        "summary": summary
    }

@app.delete("/api/logs", summary="Clear logs", tags=["Logs"])
async def clear_logs(older_than_days: Optional[int] = Query(None, description="Only clear logs older than X days")):
    """Clear system logs"""
    db.clear_logs(older_than_days=older_than_days)
    return {"status": "cleared"}

# Telegram Token Management Endpoints

class TelegramTokenInput(BaseModel):
    token: str

@app.post("/api/telegram/validate", summary="Validate telegram token", tags=["Telegram"])
async def validate_telegram_token(input: TelegramTokenInput):
    """Validate and add a Telegram bot token"""
    token = input.token.strip()

    # Validate format
    if not telegram_manager.validate_token_format(token):
        return {"success": False, "error": "Invalid token format. Expected: 123456789:ABCdefGhIJKlmNoPQRsTUVwxyZ"}

    # Test token validity
    test_result = telegram_manager.test_token(token)
    if not test_result.get('valid'):
        return {"success": False, "error": test_result.get('error', 'Invalid token')}

    # Check capabilities
    capabilities = telegram_manager.check_capabilities(token)
    if 'error' in capabilities:
        return {"success": False, "error": capabilities['error']}

    # Save to database
    bot_info = test_result.get('bot_info', {})
    db.save_telegram_token(token, bot_info, capabilities)

    return {
        "success": True,
        "bot_info": bot_info,
        "capabilities": capabilities
    }

@app.get("/api/telegram/tokens", summary="Get telegram tokens", tags=["Telegram"])
async def get_telegram_tokens():
    """Get all stored Telegram tokens"""
    tokens = db.get_telegram_tokens()
    # Mask tokens for security
    for token in tokens:
        if token.get('token'):
            token['token_masked'] = token['token'][:10] + '...' + token['token'][-10:]
            # Don't send full token to frontend
            del token['token']
    return {"tokens": tokens}

@app.post("/api/telegram/tokens/purge-invalid", summary="Purge invalid telegram tokens", tags=["Telegram"])
async def purge_invalid_telegram_tokens():
    """Test all stored tokens and delete those that are no longer valid."""
    tokens_raw = db.get_telegram_tokens_with_values()  # returns full token values
    deleted = 0
    kept = 0

    for token_row in tokens_raw:
        token_id    = token_row['id']
        token_value = token_row.get('token', '')
        if not token_value:
            continue
        result = telegram_manager.test_token(token_value)
        if result.get('valid'):
            kept += 1
        else:
            db.delete_telegram_token(token_id)
            deleted += 1

    return {"success": True, "deleted": deleted, "kept": kept}

@app.delete("/api/telegram/tokens/{token_id}", summary="Delete telegram token", tags=["Telegram"])
async def delete_telegram_token(token_id: int):
    """Delete a Telegram token"""
    success = db.delete_telegram_token(token_id)
    return {"success": success}

@app.post("/api/telegram/tokens/{token_id}/fetch-messages", summary="Fetch telegram messages", tags=["Telegram"])
async def fetch_telegram_messages(token_id: int):
    """Fetch new messages for a token"""
    # Get the actual token (unmasked) from database
    token = db.get_telegram_token_value(token_id)

    if not token:
        return {"success": False, "error": "Token not found"}

    # Fetch messages
    result = telegram_manager.get_messages(token, limit=100)

    if not result.get('success'):
        return {"success": False, "error": result.get('error', 'Failed to fetch messages')}

    # Save messages to database
    messages = result.get('messages', [])
    saved_count = db.save_telegram_messages(token_id, messages)

    return {
        "success": True,
        "fetched": len(messages),
        "saved": saved_count,
        "messages": messages
    }

@app.get("/api/telegram/messages", summary="Get telegram messages", tags=["Telegram"])
async def get_telegram_messages(
    token_id: Optional[int] = Query(None),
    limit: int = Query(100)
):
    """Get stored Telegram messages"""
    messages = db.get_telegram_messages(token_id=token_id, limit=limit)
    return {"messages": messages, "count": len(messages)}

@app.post("/api/telegram/messages/{message_id}/download-media", summary="Download telegram media", tags=["Telegram"])
async def download_telegram_media(message_id: int):
    """Download media for a specific message"""
    # Get message with token
    message = db.get_telegram_message_by_id(message_id)

    if not message:
        return {"success": False, "error": "Message not found"}

    if not message.get('has_media'):
        return {"success": False, "error": "Message has no media"}

    # Check if already downloaded
    if message.get('media_path'):
        return {
            "success": True,
            "already_downloaded": True,
            "media_path": message['media_path']
        }

    # Parse media_info
    media_info = message.get('media_info')
    if isinstance(media_info, str):
        import json
        media_info = json.loads(media_info)

    if not media_info or not media_info.get('file_id'):
        return {"success": False, "error": "No media file_id found"}

    # Download the media
    token = message.get('token')
    if not token:
        return {"success": False, "error": "Token not found for message"}

    result = telegram_manager.download_media(
        token=token,
        file_id=media_info['file_id'],
        message_id=message['message_id'],
        media_type=media_info.get('type', 'file')
    )

    if result.get('success'):
        # Update the database with the media path
        db.update_telegram_message_media_path(message_id, result['local_path'])

        # Convert local path to URL-accessible path
        # local_path: /app/media/telegram/photo/msg_123_xxx.jpg -> /media/telegram/photo/msg_123_xxx.jpg
        url_path = result['local_path'].replace(telegram_manager.media_dir, '/media/telegram')

        return {
            "success": True,
            "media_path": result['local_path'],
            "media_url": url_path,
            "filename": result['filename'],
            "file_size": result['file_size']
        }

    return {"success": False, "error": result.get('error', 'Download failed')}

@app.post("/api/telegram/messages/download-all-media", summary="Download all telegram media", tags=["Telegram"])
async def download_all_telegram_media(token_id: Optional[int] = Query(None)):
    """Download all media from messages that have media but no downloaded file"""
    messages = db.get_telegram_messages(token_id=token_id, limit=500)

    downloaded = 0
    failed = 0
    skipped = 0

    for msg in messages:
        if not msg.get('has_media'):
            continue

        if msg.get('media_path'):
            skipped += 1
            continue

        result = await download_telegram_media(msg['id'])
        if result.get('success'):
            downloaded += 1
        else:
            failed += 1

    return {
        "success": True,
        "downloaded": downloaded,
        "failed": failed,
        "skipped": skipped
    }

# SMB Scanner Endpoints

class SMBScanConfig(BaseModel):
    input_file: Optional[str] = '/app/input/ip_ranges.txt'
    scan_database: bool = False
    threads: int = 20
    username: str = 'peter'
    password: str = 'Guest'

def smb_callback(data):
    """Callback for SMB scanner updates"""
    asyncio.run(send_update(data))

@app.post("/api/smb/scan/start", summary="Start smb scan", tags=["SMB"])
async def start_smb_scan(config: SMBScanConfig):
    global active_smb_scanner

    if active_smb_scanner and active_smb_scanner.running:
        return {"error": "SMB scan already running"}

    active_smb_scanner = SMBScanner(
        username=config.username,
        password=config.password,
        callback=smb_callback
    )

    def run_scan():
        if config.scan_database:
            # Get IPs from database
            findings = db.get_all_findings()
            ips = list(set([f['ip'] for f in findings if f.get('ip')]))
            print(f"[SMB] Scanning {len(ips)} IPs from database")
            active_smb_scanner.scan_ip_list(ips, max_workers=config.threads)
        else:
            # Scan from file
            active_smb_scanner.scan_from_file(config.input_file, max_workers=config.threads)

    thread = threading.Thread(target=run_scan, daemon=True)
    thread.start()

    return {"status": "started"}

@app.post("/api/smb/scan/stop", summary="Stop smb scan", tags=["SMB"])
async def stop_smb_scan():
    global active_smb_scanner
    if active_smb_scanner:
        active_smb_scanner.stop()
    return {"status": "stopped"}

@app.get("/api/smb/scan/status", summary="Get smb status", tags=["SMB"])
async def get_smb_status():
    if active_smb_scanner:
        return {
            "running": active_smb_scanner.running,
            "stats": active_smb_scanner.stats,
            "results_count": len(active_smb_scanner.results)
        }
    return {"running": False}

@app.get("/api/smb/results", summary="Get smb results", tags=["SMB"])
async def get_smb_results():
    if active_smb_scanner:
        return {"results": active_smb_scanner.results}
    return {"results": []}

# API Key Management Endpoints

from api_key_tester import api_key_tester

class APIKeyInput(BaseModel):
    key_type: str
    key_value: str
    key_name: Optional[str] = None
    notes: Optional[str] = None

@app.post("/api/apikeys/add", summary="Add api key", tags=["API Keys"])
async def add_api_key(input: APIKeyInput):
    """Add a new API key"""
    key_type = input.key_type.strip().lower()
    key_value = input.key_value.strip()

    if not key_type or not key_value:
        return {"success": False, "error": "Key type and value are required"}

    success = db.save_api_key(
        key_type=key_type,
        key_value=key_value,
        key_name=input.key_name,
        source='manual',
        notes=input.notes
    )

    if success:
        return {"success": True, "message": "API key added successfully"}
    return {"success": False, "error": "Failed to save API key"}

@app.get("/api/apikeys", summary="Get api keys", tags=["API Keys"])
async def get_api_keys(
    key_type: Optional[str] = Query(None),
    is_valid: Optional[bool] = Query(None)
):
    """Get all API keys with optional filters"""
    keys = db.get_api_keys(key_type=key_type, is_valid=is_valid)

    # Mask the key values for security
    for key in keys:
        if key.get('key_value'):
            value = key['key_value']
            if len(value) > 20:
                key['key_value_masked'] = value[:8] + '...' + value[-8:]
            else:
                key['key_value_masked'] = value[:4] + '...' + value[-4:]
            # Keep full value for testing but mark it
            key['key_value_full'] = value

    summary = db.get_api_keys_summary()

    return {
        "keys": keys,
        "summary": summary,
        "supported_test_types": api_key_tester.get_supported_types()
    }

@app.post("/api/apikeys/{key_id}/test", summary="Test api key", tags=["API Keys"])
async def test_api_key(key_id: int):
    """Test an API key for validity"""
    key_data = db.get_api_key_by_id(key_id)

    if not key_data:
        return {"success": False, "error": "API key not found"}

    key_type = key_data.get('key_type')
    key_value = key_data.get('key_value')

    # Test the key
    result = api_key_tester.test_key(key_type, key_value)

    # Update the database with test result
    if result['valid'] is not None:
        db.update_api_key_test_result(key_id, result['valid'], result)

    return {
        "success": True,
        "key_id": key_id,
        "key_type": key_type,
        "test_result": result
    }

@app.post("/api/apikeys/{key_id}/auto-detect", summary="Auto detect api key", tags=["API Keys"])
async def auto_detect_api_key(key_id: int):
    """Auto-detect key type by testing against all supported APIs"""
    key_data = db.get_api_key_by_id(key_id)

    if not key_data:
        return {"success": False, "error": "API key not found"}

    key_value = key_data.get('key_value')

    result = api_key_tester.auto_detect_key(key_value)

    if result['detected_type']:
        db.update_api_key_type(key_id, result['detected_type'])
        db.update_api_key_test_result(key_id, True, result['result'])
        return {
            "success": True,
            "key_id": key_id,
            "detected_type": result['detected_type'],
            "test_result": result['result']
        }
    else:
        return {
            "success": True,
            "key_id": key_id,
            "detected_type": None,
            "tested": result.get('tested', []),
            "message": "Could not detect key type - no API accepted this key"
        }

@app.post("/api/apikeys/purge-invalid", summary="Purge invalid api keys", tags=["API Keys"])
async def purge_invalid_api_keys():
    """Test all untested keys, then delete every key that is invalid."""
    keys = db.get_api_keys()
    tested = 0
    deleted = 0
    supported = set(api_key_tester.get_supported_types())

    for key in keys:
        key_id   = key['id']
        key_type = key.get('key_type', '')
        key_value = key.get('key_value', '')
        is_valid = key.get('is_valid')

        # Test untested keys that have a supported type
        if is_valid is None and (key_type in supported or any(key_type.startswith(t) for t in supported)):
            result = api_key_tester.test_key(key_type, key_value)
            if result.get('valid') is not None:
                db.update_api_key_test_result(key_id, result['valid'], result)
                is_valid = result['valid']
            tested += 1

        # Delete if explicitly invalid (False / 0)
        if is_valid is False or is_valid == 0:
            db.delete_api_key(key_id)
            deleted += 1

    return {"success": True, "tested": tested, "deleted": deleted}

@app.delete("/api/apikeys/{key_id}", summary="Delete api key", tags=["API Keys"])
async def delete_api_key(key_id: int):
    """Delete an API key"""
    success = db.delete_api_key(key_id)
    return {"success": success}

@app.get("/api/apikeys/summary", summary="Get api keys summary", tags=["API Keys"])
async def get_api_keys_summary():
    """Get summary statistics for API keys"""
    summary = db.get_api_keys_summary()
    return {"summary": summary}

@app.get("/api/apikeys/supported-types", summary="Get supported key types", tags=["API Keys"])
async def get_supported_key_types():
    """Get list of key types that support testing"""
    return {"types": api_key_tester.get_supported_types()}

# ============================================================================
# Password Hash Management Endpoints
# ============================================================================

class PasswordHashInput(BaseModel):
    hash_type: str
    hash_value: str
    username: Optional[str] = None
    notes: Optional[str] = None

class PasswordHashCrackInput(BaseModel):
    plaintext: str

class HashIdentifyInput(BaseModel):
    hash: str

class HashCrackStartInput(BaseModel):
    wordlist: Optional[str] = None

@app.post("/api/hashes/add", summary="Add password hash", tags=["Hashes"])
async def add_password_hash(input: PasswordHashInput):
    """Add a new password hash"""
    hash_type = input.hash_type.strip().lower()
    hash_value = input.hash_value.strip()

    if not hash_type or not hash_value:
        return {"success": False, "error": "Hash type and value are required"}

    success = db.save_password_hash(
        hash_type=hash_type,
        hash_value=hash_value,
        username=input.username,
        source='manual',
        notes=input.notes
    )

    if success:
        return {"success": True, "message": "Password hash added successfully"}
    return {"success": False, "error": "Hash already exists or failed to save"}

@app.get("/api/hashes", summary="Get password hashes", tags=["Hashes"])
async def get_password_hashes(
    hash_type: Optional[str] = Query(None),
    is_cracked: Optional[bool] = Query(None)
):
    """Get all password hashes with optional filters"""
    hashes = db.get_password_hashes(hash_type=hash_type, is_cracked=is_cracked)

    # Mask long hash values for display + annotate with crack metadata (backend
    # is the single source of truth for hashcat mode / john format).
    for h in hashes:
        if h.get('hash_value'):
            value = h['hash_value']
            if len(value) > 40:
                h['hash_value_masked'] = value[:20] + '...' + value[-10:]
            else:
                h['hash_value_masked'] = value
            h['hash_value_full'] = value
        htype = h.get('hash_type')
        h['hashcat_mode'] = HASHCAT_MODES.get(htype)
        h['john_format'] = JOHN_FORMATS.get(htype)

    summary = db.get_password_hashes_summary()

    return {
        "hashes": hashes,
        "summary": summary
    }

# NOTE: Static routes must come BEFORE dynamic {hash_id} routes
@app.get("/api/hashes/summary", summary="Get password hashes summary", tags=["Hashes"])
async def get_password_hashes_summary():
    """Get summary statistics for password hashes"""
    summary = db.get_password_hashes_summary()
    return {"summary": summary}

@app.get("/api/hashes/export", summary="Export hashes", tags=["Hashes"])
async def export_hashes(hash_type: Optional[str] = Query(None)):
    """Export hashes in hashcat/john format"""
    export_data = db.export_hashes_for_cracking(hash_type=hash_type)
    return {"success": True, "data": export_data, "format": "user:hash or hash"}

@app.post("/api/hashes/identify", summary="Identify hash", tags=["Hashes"])
async def identify_hash_endpoint(input: HashIdentifyInput):
    """Identify candidate hash types (name-that-hash style) with hashcat modes
    and John formats for a raw hash string."""
    result = identify_hash(input.hash)
    return {"success": True, **result}

@app.get("/api/hashes/modes", summary="Get hash modes", tags=["Hashes"])
async def get_hash_modes():
    """Return the backend's hash-type -> {name, hashcat_mode, john_format} map,
    so the frontend uses a single source of truth instead of a hardcoded copy."""
    modes = {
        htype: {
            'name': meta['name'],
            'hashcat_mode': meta['hashcat_mode'],
            'john_format': meta['john_format'],
        }
        for htype, meta in HASH_METADATA.items()
    }
    return {
        "success": True,
        "modes": modes,
        "cracking_available": cracker.cracking_available(),
        "hashcat_available": cracker.hashcat_available(),
        "john_available": cracker.john_available(),
    }

@app.get("/api/hashes/{hash_id}", summary="Get password hash", tags=["Hashes"])
async def get_password_hash(hash_id: int):
    """Get a specific password hash by ID"""
    hash_data = db.get_password_hash_by_id(hash_id)
    if hash_data:
        return {"success": True, "hash": hash_data}
    return {"success": False, "error": "Hash not found"}

@app.post("/api/hashes/{hash_id}/crack", summary="Mark hash cracked", tags=["Hashes"])
async def mark_hash_cracked(hash_id: int, input: PasswordHashCrackInput):
    """Mark a hash as cracked with its plaintext (manual entry)"""
    success = db.update_password_hash_cracked(hash_id, input.plaintext)
    if success:
        return {"success": True, "message": "Hash marked as cracked"}
    return {"success": False, "error": "Failed to update hash"}

@app.post("/api/hashes/{hash_id}/crack-start", summary="Start hash crack", tags=["Hashes"])
async def start_hash_crack(hash_id: int, input: HashCrackStartInput):
    """Start a background John the Ripper wordlist crack job for a stored hash."""
    hash_data = db.get_password_hash_by_id(hash_id)
    if not hash_data:
        return {"success": False, "error": "Hash not found"}
    if hash_data.get('is_cracked'):
        return {"success": False, "error": "Hash is already cracked"}

    result = cracker.start_crack(
        hash_id=hash_id,
        hash_type=hash_data.get('hash_type', ''),
        hash_value=hash_data.get('hash_value', ''),
        wordlist=input.wordlist,
    )
    return {"success": result.get('started', False), **result}

@app.get("/api/hashes/{hash_id}/crack-status", summary="Get hash crack status", tags=["Hashes"])
async def get_hash_crack_status(hash_id: int):
    """Poll the status of a background crack job."""
    status = cracker.get_job_status(hash_id)
    if status is None:
        return {"success": True, "status": "none"}
    return {"success": True, **status}

@app.delete("/api/hashes/{hash_id}", summary="Delete password hash", tags=["Hashes"])
async def delete_password_hash(hash_id: int):
    """Delete a password hash"""
    success = db.delete_password_hash(hash_id)
    return {"success": success}

# ============================================================================
# Nuclei (custom templates only)
# ============================================================================
import nuclei_runner

class NucleiTemplateInput(BaseModel):
    name: str
    content: str

class NucleiScanInput(BaseModel):
    target: str
    templates: Optional[List[str]] = None

@app.get("/api/nuclei/status", summary="Nuclei status", tags=["Nuclei"])
async def nuclei_status():
    return {"available": nuclei_runner.nuclei_available()}

@app.get("/api/nuclei/templates", summary="Nuclei list templates", tags=["Nuclei"])
async def nuclei_list_templates():
    return {"available": nuclei_runner.nuclei_available(),
            "templates": nuclei_runner.list_templates()}

@app.post("/api/nuclei/templates", summary="Nuclei save template", tags=["Nuclei"])
def nuclei_save_template(inp: NucleiTemplateInput):
    # sync def -> runs in threadpool (validation shells out to nuclei)
    return nuclei_runner.save_template(inp.name, inp.content)

@app.delete("/api/nuclei/templates/{name}", summary="Nuclei delete template", tags=["Nuclei"])
async def nuclei_delete_template(name: str):
    return {"success": nuclei_runner.delete_template(name)}

@app.post("/api/nuclei/scan", summary="Nuclei scan", tags=["Nuclei"])
def nuclei_scan(inp: NucleiScanInput):
    # sync def -> runs in threadpool so the long subprocess never blocks the loop
    return nuclei_runner.run_scan(inp.target, inp.templates)

# ============================================================================
# Live Telegram monitor — polls harvested bot tokens for new messages/media
# ============================================================================
telegram_monitor_thread = None
telegram_monitor_enabled = False
telegram_monitor_interval = int(os.getenv('TELEGRAM_MONITOR_INTERVAL', '60'))
telegram_monitor_stats = {'last_run': None, 'new_messages': 0, 'tokens_polled': 0, 'running': False}

def telegram_monitor_loop():
    global telegram_monitor_stats
    telegram_monitor_stats['running'] = True
    while telegram_monitor_enabled:
        try:
            tokens = db.get_telegram_tokens_with_values()
            new_total, polled = 0, 0
            for t in tokens:
                if not telegram_monitor_enabled:
                    break
                if t.get('is_valid') is False:
                    continue
                tok, tid = t.get('token'), t.get('id')
                if not tok:
                    continue
                res = telegram_manager.get_messages(tok, limit=100)
                polled += 1
                if res.get('success'):
                    new_total += db.save_telegram_messages(tid, res.get('messages', []))
                # Publish progress incrementally so the UI reflects the live poll.
                telegram_monitor_stats.update({
                    'last_run': datetime.now().isoformat(),
                    'new_messages': new_total, 'tokens_polled': polled, 'running': True,
                })
                time.sleep(0.3)  # gentle rate-limit across bots
        except Exception as e:
            db.log_error('TELEGRAM', f'Monitor loop error: {e}', error_type=type(e).__name__)
        for _ in range(telegram_monitor_interval):
            if not telegram_monitor_enabled:
                break
            time.sleep(1)
    telegram_monitor_stats['running'] = False

@app.post("/api/telegram/monitor/start", summary="Start telegram monitor", tags=["Telegram"])
async def start_telegram_monitor():
    global telegram_monitor_thread, telegram_monitor_enabled
    if telegram_monitor_enabled and telegram_monitor_thread and telegram_monitor_thread.is_alive():
        return {"success": True, "status": "already running"}
    telegram_monitor_enabled = True
    telegram_monitor_thread = threading.Thread(target=telegram_monitor_loop, daemon=True)
    telegram_monitor_thread.start()
    return {"success": True, "status": "started"}

@app.post("/api/telegram/monitor/stop", summary="Stop telegram monitor", tags=["Telegram"])
async def stop_telegram_monitor():
    global telegram_monitor_enabled
    telegram_monitor_enabled = False
    return {"success": True, "status": "stopping"}

@app.get("/api/telegram/monitor/status", summary="Telegram monitor status", tags=["Telegram"])
async def telegram_monitor_status():
    return {"enabled": telegram_monitor_enabled, **telegram_monitor_stats}

@app.get("/api/telegram/feed", summary="Telegram feed", tags=["Telegram"])
async def telegram_feed(limit: int = Query(100)):
    return {"messages": db.get_telegram_feed(limit=limit)}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)