from __future__ import annotations

import base64
import binascii
import ipaddress
import math
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .configuration import CONFIG
from .knowledge_base import _DOC_GOSSIP_KEYS, _LEGACY_TLS_RE, _WEAK_CIPHER_RE

def tb(v: Any) -> Optional[bool]:
    """Tri-state boolean: None when unset / unparsable."""
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    s = str(v).strip().lower()
    if s in ("true", "1", "yes", "on", "enabled"):
        return True
    if s in ("false", "0", "no", "off", "disabled", ""):
        return False
    return None


def host_scope(h: str) -> str:
    h = (h or "").strip().strip("[]")
    if not h or h in ("0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0"):
        return "wildcard"
    if "{{" in h:
        return "template"
    if h.startswith("unix:"):
        return "unix"
    if h.lower() == "localhost":
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "hostname"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"


def addr_list(v: Any) -> List[str]:
    if v is None:
        return []
    if isinstance(v, list):
        out: List[str] = []
        for x in v:
            out.extend(addr_list(x))
        return out
    return [p for p in re.split(r"[\s,]+", str(v).strip()) if p]


def is_network(h: str) -> bool:
    return host_scope(h) not in ("loopback", "unix")


def parse_url(u: str) -> Tuple[str, str, Optional[int]]:
    u = u.strip()
    if "://" not in u:
        u = "http://" + u if not u.startswith("unix") else u
    try:
        sp = urlsplit(u)
        return (sp.scheme.lower(), sp.hostname or "", sp.port)
    except ValueError:
        return ("?", "", None)


def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]


def is_reference(v: Any) -> bool:
    """Values pulled from env / files / templates are not inline secrets."""
    s = str(v or "").strip()
    return bool(re.match(r"^(\$\{|\{\{|env\(|file\(|@|vault:|<)", s)) or s.lower() in ("", "anonymous")


def entropy_bits(b: bytes) -> float:
    if not b:
        return 0.0
    freq: Dict[int, int] = {}
    for x in b:
        freq[x] = freq.get(x, 0) + 1
    return -sum((c / len(b)) * math.log2(c / len(b)) for c in freq.values()) * len(b)


def gossip_key_issue(key: str) -> Tuple[Optional[str], str]:
    """Returns (rule_id or None, reason)."""
    k = key.strip()
    if not k:
        return "OCX-008", "encrypt is empty"
    if is_reference(k):
        return None, "externally supplied"
    if k in _DOC_GOSSIP_KEYS:
        return "OCX-009", "key published in HashiCorp documentation"
    try:
        raw = base64.b64decode(k, validate=True)
    except (binascii.Error, ValueError):
        return "OCX-010", "not valid base64"
    if len(raw) not in (16, 24, 32):
        return "OCX-010", "decodes to " + str(len(raw)) + " bytes (need 16/24/32)"
    if len(set(raw)) < 8 or entropy_bits(raw) < len(raw) * 3:
        return "OCX-010", "decoded key has very low entropy"
    if len(raw) == 16:
        return None, "AES-128 key (consider 32-byte AES-256)"
    return None, "AES-" + str(len(raw) * 8) + " key"


def tls_version_weak(v: Any) -> bool:
    s = str(v or "").strip()
    return bool(s) and bool(_LEGACY_TLS_RE.match(s))


def weak_ciphers(v: Any) -> List[str]:
    return [c for c in addr_list(v) if _WEAK_CIPHER_RE.search(c)]


def duration_hours(v: Any) -> Optional[float]:
    s = str(v or "").strip().lower()
    if not s:
        return None
    total, found = 0.0, False
    for num, unit in re.findall(r"(\d+(?:\.\d+)?)(ms|h|m|s|d)", s):
        found = True
        total += float(num) * {"h": 1, "m": 1 / 60, "s": 1 / 3600, "ms": 1 / 3600000, "d": 24}[unit]
    return total if found else None
