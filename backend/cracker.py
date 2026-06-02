"""Password-hash cracking integration.

Runs bounded, wordlist-based crack jobs in background threads and tracks their
status in memory. Two engines are supported:

* hashcat (primary) - covers every mode we map in HASH_METADATA (HASHCAT_MODES),
  including raw MD5/SHA*, NTLM, MySQL, etc. Runs CPU-only via the POCL OpenCL
  backend, so no GPU is required.
* John the Ripper (fallback) - used for types with a john_format but no hashcat
  mode (e.g. yescrypt), and as a backup if hashcat is unavailable.

On success the plaintext is written back via update_password_hash_cracked().
Both engines degrade gracefully: if neither binary can handle a hash the job
finishes as 'unsupported' rather than erroring.
"""
import os
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Dict, Any, Optional

from database import db
from scanner import JOHN_FORMATS, HASHCAT_MODES

DEFAULT_WORDLIST = os.environ.get('CRACK_WORDLIST', '/app/wordlists/common.txt')
CRACK_TIMEOUT = int(os.environ.get('CRACK_TIMEOUT', '600'))

_jobs: Dict[int, Dict[str, Any]] = {}
_jobs_lock = threading.Lock()


def hashcat_available() -> bool:
    return shutil.which('hashcat') is not None


def john_available() -> bool:
    return shutil.which('john') is not None


def cracking_available() -> bool:
    return hashcat_available() or john_available()


def get_job_status(hash_id: int) -> Optional[Dict[str, Any]]:
    with _jobs_lock:
        return dict(_jobs[hash_id]) if hash_id in _jobs else None


def _set(hash_id: int, **kw):
    with _jobs_lock:
        _jobs.setdefault(hash_id, {}).update(kw)


def _crack_with_hashcat(mode: int, hash_value: str, wordlist: str) -> Optional[str]:
    """Return plaintext if hashcat cracks the hash, else None. Raises on hard
    errors so the caller can fall back to John."""
    tmpdir = tempfile.mkdtemp()
    hashfile = os.path.join(tmpdir, 'h.txt')
    potfile = os.path.join(tmpdir, 'h.pot')
    try:
        with open(hashfile, 'w') as f:
            f.write(hash_value + '\n')
        run_cmd = ['hashcat', '-m', str(mode), '-a', '0', '--force', '--quiet',
                   '--potfile-path', potfile, hashfile, wordlist]
        subprocess.run(run_cmd, capture_output=True, text=True, timeout=CRACK_TIMEOUT)

        show = subprocess.run(
            ['hashcat', '-m', str(mode), '--show', '--potfile-path', potfile, hashfile],
            capture_output=True, text=True, timeout=60
        )
        for line in show.stdout.splitlines():
            line = line.rstrip('\n')
            # hashcat --show prints "<hash>:<plaintext>"; recover plaintext by
            # stripping the known hash prefix (plaintext may itself contain ':').
            if line.lower().startswith(hash_value.lower() + ':'):
                return line[len(hash_value) + 1:]
        # Fallback: parse the potfile directly.
        if os.path.exists(potfile):
            with open(potfile) as f:
                for line in f:
                    line = line.rstrip('\n')
                    if ':' in line:
                        return line.split(':', 1)[1]
        return None
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _crack_with_john(john_format: Optional[str], hash_value: str, wordlist: str) -> Optional[str]:
    """Return plaintext if John cracks the hash, else None."""
    tmp = None
    try:
        with tempfile.NamedTemporaryFile('w', suffix='.hash', delete=False) as f:
            f.write(hash_value + '\n')
            tmp = f.name

        def _run(fmt):
            cmd = ['john', f'--wordlist={wordlist}']
            if fmt:
                cmd.append(f'--format={fmt}')
            cmd.append(tmp)
            return subprocess.run(cmd, capture_output=True, text=True, timeout=CRACK_TIMEOUT)

        proc = _run(john_format)
        # Core John may not know a jumbo format name; retry with auto-detection.
        if john_format and 'Unknown ciphertext format' in (proc.stderr + proc.stdout):
            _run(None)

        show = subprocess.run(['john', '--show', tmp], capture_output=True, text=True, timeout=60)
        for line in show.stdout.splitlines():
            line = line.strip()
            if not line or ('password hash' in line.lower() and 'cracked' in line.lower()):
                continue
            if ':' in line:
                parts = line.split(':')
                if len(parts) >= 2 and parts[1]:
                    return parts[1]
        return None
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _run_crack(hash_id: int, hash_type: str, hash_value: str, wordlist: str):
    _set(hash_id, status='running', engine=None, started_at=time.time(),
         plaintext=None, error=None)
    mode = HASHCAT_MODES.get(hash_type)
    jfmt = JOHN_FORMATS.get(hash_type)
    plaintext = None
    engine = None
    try:
        if mode is not None and hashcat_available():
            engine = 'hashcat'
            try:
                plaintext = _crack_with_hashcat(mode, hash_value, wordlist)
            except Exception as e:
                _set(hash_id, error=f'hashcat: {e}')
        if plaintext is None and john_available() and jfmt is not None:
            engine = 'john' if plaintext is None else engine
            plaintext = _crack_with_john(jfmt, hash_value, wordlist)

        if plaintext is not None:
            db.update_password_hash_cracked(hash_id, plaintext)
            _set(hash_id, status='cracked', engine=engine, plaintext=plaintext,
                 finished_at=time.time())
        elif mode is None and jfmt is None:
            _set(hash_id, status='unsupported', finished_at=time.time(),
                 error='No hashcat mode or john format for this hash type')
        else:
            _set(hash_id, status='exhausted', engine=engine, finished_at=time.time())
    except subprocess.TimeoutExpired:
        _set(hash_id, status='timeout', engine=engine, finished_at=time.time())
    except Exception as e:
        _set(hash_id, status='error', engine=engine, error=str(e), finished_at=time.time())


def start_crack(hash_id: int, hash_type: str, hash_value: str,
                wordlist: Optional[str] = None) -> Dict[str, Any]:
    """Kick off a background crack job. Returns immediately with start status."""
    if not cracking_available():
        return {'started': False, 'error': 'No cracking engine (hashcat/john) installed'}

    wl = wordlist or DEFAULT_WORDLIST
    if not os.path.exists(wl):
        return {'started': False, 'error': f'Wordlist not found: {wl}'}

    with _jobs_lock:
        if _jobs.get(hash_id, {}).get('status') == 'running':
            return {'started': False, 'error': 'A crack job is already running for this hash'}

    threading.Thread(
        target=_run_crack, args=(hash_id, hash_type, hash_value, wl), daemon=True
    ).start()
    return {
        'started': True, 'status': 'running', 'wordlist': wl,
        'hashcat_mode': HASHCAT_MODES.get(hash_type),
        'john_format': JOHN_FORMATS.get(hash_type),
    }
