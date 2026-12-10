from __future__ import annotations

from typing import Dict, List

from .ansi_colour_system import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]


_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}


_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}


_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}


_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5


_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}


CATEGORIES: Dict[str, str] = {
    "acl":         "ACL / Authorization",
    "exec":        "Script Checks & Remote Exec",
    "gossip":      "Gossip Encryption",
    "tls":         "TLS / mTLS",
    "exposure":    "Network Exposure, API & UI",
    "secrets":     "Secrets in Configuration",
    "connect":     "Service Mesh / Connect CA",
    "etcd":        "etcd Client / Peer Security",
    "storage":     "Data, Snapshots, Quorum & Quotas",
    "drivers":     "Nomad Task Drivers & Volumes",
    "integration": "Vault / Consul Integration",
    "debug":       "Debug, Profiling & Logging",
    "perms":       "File Permissions",
    "parser":      "Configuration Hygiene",
}


PRODUCTS: Dict[str, str] = {"consul": "HashiCorp Consul", "etcd": "etcd", "nomad": "HashiCorp Nomad"}


def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))


def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
