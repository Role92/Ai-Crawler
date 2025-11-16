from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional
import asyncio
import json
from scanner import DeepWebScanner
from database import db
from telegram_manager import telegram_manager
from smb_scanner import SMBScanner
import threading
import time
from datetime import datetime, timedelta

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanConfig(BaseModel):
    ip_range: Optional[str] = None
    input_file: Optional[str] = None
    ports: List[int] = [80, 443, 8080, 8081, 3000, 3128, 5000, 8443, 4434]
    threads: int = 50
    test_credentials: bool = False

active_scanner = None
active_smb_scanner = None
active_connections: List[WebSocket] = []
last_stats_update = 0

# Watchdog state
watchdog_enabled = False
watchdog_thread = None
last_ip_tracked = None
last_ip_timestamp = None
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

def watchdog_monitor():
    """Monitor scanner for stuck state and restart if necessary"""
    global active_scanner, last_ip_tracked, last_ip_timestamp, watchdog_enabled, scan_config_backup

    print("[WATCHDOG] Started monitoring scanner")
    stuck_timeout = timedelta(minutes=30)

    while watchdog_enabled:
        try:
            time.sleep(60)  # Check every minute

            if not active_scanner or not active_scanner.running:
                print("[WATCHDOG] Scanner not running, monitoring paused")
                continue

            current_ip = active_scanner.stats.get('current_ip')

            if not current_ip:
                continue

            # Check if IP changed
            if current_ip != last_ip_tracked:
                print(f"[WATCHDOG] IP changed: {last_ip_tracked} -> {current_ip}")
                last_ip_tracked = current_ip
                last_ip_timestamp = datetime.now()
            else:
                # Same IP, check how long
                time_stuck = datetime.now() - last_ip_timestamp

                if time_stuck > stuck_timeout:
                    print(f"[WATCHDOG] ⚠️ Scanner stuck on {current_ip} for {time_stuck}")
                    print(f"[WATCHDOG] Restarting scanner...")

                    # Stop current scanner
                    active_scanner.stop()
                    time.sleep(5)

                    # Restart with same config
                    if scan_config_backup:
                        print(f"[WATCHDOG] Restarting scan with config: {scan_config_backup}")

                        active_scanner = DeepWebScanner(
                            ports=scan_config_backup['ports'],
                            callback=scanner_callback,
                            test_credentials=scan_config_backup.get('test_credentials', False)
                        )
                        active_scanner.running = True

                        def run_scan():
                            if scan_config_backup.get('input_file'):
                                active_scanner.scan_from_file(
                                    scan_config_backup['input_file'],
                                    max_workers=scan_config_backup['threads']
                                )
                            elif scan_config_backup.get('ip_range'):
                                active_scanner.scan_ip_range(
                                    scan_config_backup['ip_range'],
                                    max_workers=scan_config_backup['threads']
                                )

                        thread = threading.Thread(target=run_scan, daemon=True)
                        thread.start()

                        # Reset tracking
                        last_ip_tracked = None
                        last_ip_timestamp = datetime.now()

                        print("[WATCHDOG] Scanner restarted successfully")
                    else:
                        print("[WATCHDOG] No config backup available, cannot restart")
                else:
                    minutes_stuck = int(time_stuck.total_seconds() / 60)
                    if minutes_stuck > 0 and minutes_stuck % 5 == 0:  # Log every 5 minutes
                        print(f"[WATCHDOG] Scanner on {current_ip} for {minutes_stuck} minutes")

        except Exception as e:
            print(f"[WATCHDOG] Error: {e}")

    print("[WATCHDOG] Stopped monitoring")

def scanner_callback(data):
    global last_stats_update
    import time

    # Throttle stats updates to max once per second
    if data['type'] == 'stats':
        current_time = time.time()
        if current_time - last_stats_update < 1.0:
            return  # Skip this update
        last_stats_update = current_time

    asyncio.run(send_update(data))

@app.post("/api/scan/start")
async def start_scan(config: ScanConfig):
    global active_scanner, watchdog_enabled, watchdog_thread, scan_config_backup, last_ip_timestamp

    if active_scanner and active_scanner.running:
        return {"error": "Scan already running"}

    # Backup config for watchdog restart
    scan_config_backup = {
        'ip_range': config.ip_range,
        'input_file': config.input_file,
        'ports': config.ports,
        'threads': config.threads,
        'test_credentials': config.test_credentials
    }

    active_scanner = DeepWebScanner(
        ports=config.ports,
        callback=scanner_callback,
        test_credentials=config.test_credentials
    )
    active_scanner.running = True

    def run_scan():
        if config.input_file:
            active_scanner.scan_from_file(config.input_file, max_workers=config.threads)
        elif config.ip_range:
            active_scanner.scan_ip_range(config.ip_range, max_workers=config.threads)

    thread = threading.Thread(target=run_scan, daemon=True)
    thread.start()

    # Start watchdog if not already running
    if not watchdog_enabled:
        watchdog_enabled = True
        last_ip_timestamp = datetime.now()
        watchdog_thread = threading.Thread(target=watchdog_monitor, daemon=True)
        watchdog_thread.start()
        print("[WATCHDOG] Enabled for this scan")

    return {"status": "started"}

@app.post("/api/scan/stop")
async def stop_scan():
    global active_scanner, watchdog_enabled
    if active_scanner:
        active_scanner.stop()
    # Disable watchdog when manually stopping
    watchdog_enabled = False
    print("[WATCHDOG] Disabled (manual stop)")
    return {"status": "stopped"}

@app.get("/api/scan/status")
async def get_status():
    if active_scanner:
        return {
            "running": active_scanner.running,
            "stats": active_scanner.stats,
            "results_count": len(active_scanner.results)
        }
    return {"running": False}

@app.get("/api/results")
async def get_results(
    limit: Optional[int] = Query(None, description="Limit number of results"),
    offset: int = Query(0, description="Offset for pagination"),
    category: Optional[str] = Query(None, description="Filter by category")
):
    # Get findings from database
    findings = db.get_all_findings(limit=limit, offset=offset, category=category)
    total_count = db.get_findings_count(category=category)
    categories_summary = db.get_categories_summary()

    return {
        "results": findings,
        "total": total_count,
        "categories": categories_summary
    }

@app.delete("/api/results")
async def clear_results():
    """Clear all findings from database"""
    db.clear_findings()
    return {"status": "cleared"}

# Telegram Token Management Endpoints

class TelegramTokenInput(BaseModel):
    token: str

@app.post("/api/telegram/validate")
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

@app.get("/api/telegram/tokens")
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

@app.delete("/api/telegram/tokens/{token_id}")
async def delete_telegram_token(token_id: int):
    """Delete a Telegram token"""
    success = db.delete_telegram_token(token_id)
    return {"success": success}

@app.post("/api/telegram/tokens/{token_id}/fetch-messages")
async def fetch_telegram_messages(token_id: int):
    """Fetch new messages for a token"""
    # Get token from database
    tokens = db.get_telegram_tokens()
    token_data = next((t for t in tokens if t['id'] == token_id), None)

    if not token_data:
        return {"success": False, "error": "Token not found"}

    # Get the actual token (need to query again without masking)
    import sqlite3
    conn = sqlite3.connect("data/scanner.db")
    cursor = conn.cursor()
    cursor.execute("SELECT token FROM telegram_tokens WHERE id = ?", (token_id,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        return {"success": False, "error": "Token not found"}

    token = row[0]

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

@app.get("/api/telegram/messages")
async def get_telegram_messages(
    token_id: Optional[int] = Query(None),
    limit: int = Query(100)
):
    """Get stored Telegram messages"""
    messages = db.get_telegram_messages(token_id=token_id, limit=limit)
    return {"messages": messages, "count": len(messages)}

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

@app.post("/api/smb/scan/start")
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

@app.post("/api/smb/scan/stop")
async def stop_smb_scan():
    global active_smb_scanner
    if active_smb_scanner:
        active_smb_scanner.stop()
    return {"status": "stopped"}

@app.get("/api/smb/scan/status")
async def get_smb_status():
    if active_smb_scanner:
        return {
            "running": active_smb_scanner.running,
            "stats": active_smb_scanner.stats,
            "results_count": len(active_smb_scanner.results)
        }
    return {"running": False}

@app.get("/api/smb/results")
async def get_smb_results():
    if active_smb_scanner:
        return {"results": active_smb_scanner.results}
    return {"results": []}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)