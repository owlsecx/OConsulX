from __future__ import annotations

import re
from pathlib import Path
from typing import Any, List, Tuple

from .presence import path_is_file

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^\s*"?(?:datacenter|region|data_dir|server|acl|encrypt\w*|verify_\w+|client_addr|bind_addr|advertise\w*|ports|addresses|tls|services?|checks?|enable_\w+|disable_\w+|client|plugin|vault|consul|telemetry|ui\w*|retry_join|node_name|log_\w+|performance|connect|limits|audit|http|key_file|cert_file|ca_file|name)"?\s*(?:[=:{]|\s"[^"]*"\s*\{) | [{,]\s*"(?:datacenter|data_dir|server|acl|encrypt|client_addr|bind_addr|ports|services?|tls)"\s*: | ^\s*(?:name|listen-\S+|data-dir|wal-dir|client-transport-security|peer-transport-security|advertise-\S+|initial-\S+|auth-token|quota-backend-bytes|client-cert-auth|log-level|enable-\S+|cipher-suites)\s*: | ^\s*\#?\s*(?:export\s+)?ETCD_\w+=""", re.I | re.M | re.X)
_LIMIT = 2_000_000


def why_unknown(path: Path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    try:
        files = [path] if path_is_file(path) else sorted(p for p in path.rglob("*") if path_is_file(p))[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "cannot be read"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text):
            return ""
    return denied or "no Consul / etcd / Nomad setting in it"


def known_only(paths: Any, skipped: List[Tuple[Path, str]], leave: Tuple[str, ...] = ()) -> Any:
    """The same list (or dict of lists) without unknown files; those go to `skipped`."""
    if isinstance(paths, dict):
        return {k: v if k in leave else known_only(v, skipped) for k, v in paths.items()}
    out = []
    for p in paths:
        reason = why_unknown(p)
        if reason:
            skipped.append((p, reason))
        else:
            out.append(p)
    return out
