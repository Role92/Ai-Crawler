import subprocess
import json
import random
from typing import List, Dict, Any, Optional
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
import socket
import requests
import os


class SMBScanner:
    def __init__(self, username: str = "peter", password: str = "Guest", callback=None):
        self.username = username
        self.password = password
        self.callback = callback
        self.running = False
        self.stats = {
            'total_checked': 0,
            'smb_open': 0,
            'readable_shares': 0,
            'current_ip': None,
            # Total IPs queued for this scan, so the UI can render a progress bar
            # (total_checked / total_ips). Set when the scan list is finalized.
            'total_ips': 0,
        }
        self.results = []

    def check_smb_port(self, ip: str, port: int = 445, timeout: int = 2) -> bool:
        """Check if SMB port is open"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            return result == 0
        except:
            return False

    def list_shares(self, ip: str) -> Optional[List[str]]:
        """List SMB shares on the target"""
        try:
            cmd = [
                'smbclient',
                '-L', f'//{ip}',
                '-U', f'{self.username}%{self.password}',
                '-N',  # No password prompt
                '--option=client min protocol=NT1'  # Support older SMB versions
            ]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=10
            )

            if result.returncode != 0:
                return None

            # Parse shares from output
            shares = []
            in_shares_section = False

            for line in result.stdout.split('\n'):
                line = line.strip()

                if 'Sharename' in line and 'Type' in line:
                    in_shares_section = True
                    continue

                if in_shares_section:
                    if line.startswith('---'):
                        continue
                    if not line or line.startswith('SMB') or line.startswith('reconnect'):
                        break

                    # Parse share name (format: "ShareName      Type      Comment")
                    parts = line.split()
                    if len(parts) >= 2:
                        share_name = parts[0]
                        share_type = parts[1]

                        # Only include Disk shares
                        if share_type == 'Disk':
                            shares.append(share_name)

            return shares if shares else None

        except subprocess.TimeoutExpired:
            print(f"[SMB] Timeout listing shares on {ip}")
            return None
        except Exception as e:
            print(f"[SMB] Error listing shares on {ip}: {e}")
            return None

    def list_share_contents(self, ip: str, share: str, max_items: int = 10) -> Optional[List[Dict[str, str]]]:
        """List contents of a specific share"""
        try:
            cmd = [
                'smbclient',
                f'//{ip}/{share}',
                '-U', f'{self.username}%{self.password}',
                '-c', 'ls',
                '--option=client min protocol=NT1'
            ]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=15
            )

            if result.returncode != 0:
                return None

            # Parse directory listing
            items = []
            for line in result.stdout.split('\n'):
                line = line.strip()

                # Skip empty lines and SMB messages
                if not line or line.startswith('SMB') or 'blocks of size' in line:
                    continue

                # Parse directory entries
                if line and not line.startswith('.') and not line.startswith('..'):
                    parts = line.split()
                    if len(parts) >= 1:
                        name = parts[0]
                        # Determine if directory or file
                        is_dir = 'D' in line if len(parts) > 1 else False

                        items.append({
                            'name': name,
                            'type': 'directory' if is_dir else 'file'
                        })

                        if len(items) >= max_items:
                            break

            return items if items else None

        except subprocess.TimeoutExpired:
            print(f"[SMB] Timeout reading share {share} on {ip}")
            return None
        except Exception as e:
            print(f"[SMB] Error reading share {share} on {ip}: {e}")
            return None

    def send_discord_notification(self, ip: str, shares_info: List[Dict[str, Any]]):
        """Send Discord notification for readable shares"""
        webhook_url = os.getenv('DISCORD_WEBHOOK_URL')
        if not webhook_url:
            return

        try:
            # Build message
            embed = {
                "title": "🗂️ Readable SMB Shares Found",
                "color": 0x00ff00,  # Green
                "fields": [
                    {
                        "name": "IP Address",
                        "value": f"```\\\\{ip}```",
                        "inline": False
                    },
                    {
                        "name": "Credentials",
                        "value": f"```{self.username}:{self.password}```",
                        "inline": False
                    }
                ],
                "timestamp": datetime.utcnow().isoformat()
            }

            # Add share information
            for share_info in shares_info[:3]:  # Limit to 3 shares in Discord
                share_name = share_info['share']
                contents = share_info.get('contents', [])

                contents_text = '\n'.join([
                    f"{'📁' if item['type'] == 'directory' else '📄'} {item['name']}"
                    for item in contents[:10]
                ])

                if not contents_text:
                    contents_text = "(Empty or no read access)"

                embed["fields"].append({
                    "name": f"Share: {share_name}",
                    "value": f"```\n{contents_text}\n```",
                    "inline": False
                })

            if len(shares_info) > 3:
                embed["fields"].append({
                    "name": "Additional Shares",
                    "value": f"+ {len(shares_info) - 3} more shares found",
                    "inline": False
                })

            payload = {
                "embeds": [embed]
            }

            requests.post(webhook_url, json=payload, timeout=5)
            print(f"[DISCORD] Notification sent for {ip}")

        except Exception as e:
            print(f"[DISCORD] Failed to send notification: {e}")

    def scan_ip(self, ip: str) -> Optional[Dict[str, Any]]:
        """Scan a single IP for SMB shares"""
        if not self.running:
            return None

        self.stats['total_checked'] += 1
        self.stats['current_ip'] = ip

        # Send stats update
        if self.callback:
            self.callback({'type': 'smb_stats', 'data': self.stats})

        # Check if SMB port is open
        if not self.check_smb_port(ip, 445):
            return None

        print(f"[SMB] Port 445 open on {ip}")
        self.stats['smb_open'] += 1

        # List shares
        shares = self.list_shares(ip)
        if not shares:
            return None

        print(f"[SMB] Found {len(shares)} shares on {ip}: {', '.join(shares)}")

        # Try to read each share
        readable_shares = []
        for share in shares:
            contents = self.list_share_contents(ip, share, max_items=10)
            if contents:
                print(f"[SMB] Readable share: \\\\{ip}\\{share} ({len(contents)} items)")
                readable_shares.append({
                    'share': share,
                    'contents': contents,
                    'item_count': len(contents)
                })

        if not readable_shares:
            return None

        # Found readable shares!
        self.stats['readable_shares'] += 1

        result = {
            'ip': ip,
            'port': 445,
            'username': self.username,
            'password': self.password,
            'shares': readable_shares,
            'share_count': len(readable_shares),
            'timestamp': datetime.now().isoformat(),
            'category': 'smb_share'
        }

        # Send Discord notification
        self.send_discord_notification(ip, readable_shares)

        # Send result callback
        if self.callback:
            self.callback({'type': 'smb_result', 'data': result})

        return result

    def scan_ip_list(self, ips: List[str], max_workers: int = 20):
        """Scan a list of IPs for SMB shares"""
        self.running = True

        # Randomize order
        ips_shuffled = ips.copy()
        random.shuffle(ips_shuffled)

        # Publish the total up front so the UI progress bar has a denominator.
        self.stats['total_ips'] = len(ips_shuffled)
        if self.callback:
            self.callback({'type': 'smb_stats', 'data': self.stats})

        print(f"[SMB] Starting scan of {len(ips_shuffled)} IPs (randomized order)")

        def scan_target(ip):
            if not self.running:
                return None
            result = self.scan_ip(ip)
            if result:
                self.results.append(result)
            return result

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            executor.map(scan_target, ips_shuffled)

        print(f"[SMB] Scan complete. Found {self.stats['readable_shares']} hosts with readable shares")

        return self.stats

    def scan_from_file(self, input_file: str, max_workers: int = 20):
        """Scan IPs from a file"""
        print(f"[SMB] Reading IPs from {input_file}")

        try:
            with open(input_file, 'r') as f:
                lines = f.readlines()

            # Extract all IPs from ranges
            ips = []
            for line in lines:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue

                # Parse IP range
                if '-' in line:
                    import ipaddress
                    start_ip, end_ip = line.split('-')
                    start = ipaddress.IPv4Address(start_ip.strip())
                    end = ipaddress.IPv4Address(end_ip.strip())

                    current = start
                    while current <= end:
                        ips.append(str(current))
                        current += 1
                elif '/' in line:
                    import ipaddress
                    network = ipaddress.ip_network(line.strip())
                    ips.extend([str(ip) for ip in network.hosts()])
                else:
                    ips.append(line)

            print(f"[SMB] Found {len(ips)} IPs to scan")
            return self.scan_ip_list(ips, max_workers)

        except Exception as e:
            print(f"[SMB] Error reading file: {e}")
            return None

    def stop(self):
        """Stop the scanner"""
        print("[SMB] Stopping scanner...")
        self.running = False
