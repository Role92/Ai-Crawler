"""Hash identification — name-that-hash / hashid style.

Takes a raw hash string and returns candidate hash types, each annotated with the
hashcat -m mode and John the Ripper format so the result is directly actionable
for cracking. Structured (prefixed) formats are matched with high confidence via
anchored fullmatch against HASH_METADATA (the single source of truth in
scanner.py); ambiguous raw hex strings are resolved by length into the common
candidate set, mirroring how hashid/name-that-hash present multiple options.
"""
import re
from typing import Dict, Any, List

from scanner import HASH_METADATA

# Raw hex strings are ambiguous: a 32-char hex could be MD5, NTLM, MD4, etc.
# Map hex length -> ordered list of (type, name, hashcat_mode, john_format).
# Modes per hashcat.net/wiki/doku.php?id=example_hashes.
_RAW_HEX_ALTERNATES: Dict[int, List] = {
    16: [
        ('mysql323', 'MySQL323', 200, 'mysql'),
    ],
    32: [
        ('md5', 'MD5', 0, 'raw-md5'),
        ('ntlm', 'NTLM', 1000, 'nt'),
        ('md4', 'MD4', 900, 'raw-md4'),
        ('lm', 'LM', 3000, 'lm'),
        ('md5_double', 'md5(md5($pass))', 2600, 'raw-md5'),
    ],
    40: [
        ('sha1', 'SHA-1', 100, 'raw-sha1'),
        ('mysql_sha1', 'MySQL4.1+ (no leading *)', 300, 'mysql-sha1'),
        ('ripemd160', 'RIPEMD-160', 6000, 'ripemd-160'),
    ],
    56: [
        ('sha224', 'SHA-224', None, 'raw-sha224'),
    ],
    64: [
        ('sha256', 'SHA-256', 1400, 'raw-sha256'),
        ('sha3_256', 'SHA3-256', 17400, 'raw-sha3-256'),
        ('blake2b_256', 'BLAKE2b-256', None, None),
    ],
    96: [
        ('sha384', 'SHA-384', 10800, 'raw-sha384'),
    ],
    128: [
        ('sha512', 'SHA-512', 1700, 'raw-sha512'),
        ('whirlpool', 'Whirlpool', 6100, 'whirlpool'),
        ('sha3_512', 'SHA3-512', 17600, 'raw-sha3-512'),
    ],
}

_HEX_RE = re.compile(r'^[a-fA-F0-9]+$')
# Raw-hex entries in HASH_METADATA we down-rank to 'low' confidence on their own
# (length alone is not enough to be sure of the algorithm).
_RAW_METADATA_TYPES = {'md5_hash', 'sha1_hash', 'sha256_hash', 'sha512_hash'}


def identify_hash(raw: str) -> Dict[str, Any]:
    """Return identification candidates for a single hash string."""
    candidate = (raw or '').strip()
    results: List[Dict[str, Any]] = []
    seen = set()

    def add(htype, name, mode, john, confidence):
        if htype in seen:
            return
        seen.add(htype)
        results.append({
            'type': htype,
            'name': name,
            'hashcat_mode': mode,
            'john_format': john,
            'confidence': confidence,
        })

    if not candidate:
        return {'input': '', 'length': 0, 'candidates': [], 'count': 0}

    # 1. Structured / prefixed formats — anchored fullmatch, high confidence.
    for htype, meta in HASH_METADATA.items():
        if not meta.get('identify'):
            continue
        try:
            if re.fullmatch(meta['regex'], candidate, meta.get('flags', 0)):
                confidence = 'low' if htype in _RAW_METADATA_TYPES else 'high'
                add(htype, meta['name'], meta['hashcat_mode'], meta['john_format'], confidence)
        except re.error:
            continue

    # 2. Raw-hex length-based alternates.
    if _HEX_RE.match(candidate):
        for htype, name, mode, john in _RAW_HEX_ALTERNATES.get(len(candidate), []):
            add(htype, name, mode, john, 'low')

    # High-confidence (structured) candidates first.
    results.sort(key=lambda r: 0 if r['confidence'] == 'high' else 1)

    return {
        'input': candidate,
        'length': len(candidate),
        'candidates': results,
        'count': len(results),
    }
