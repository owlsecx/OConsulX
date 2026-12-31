from __future__ import annotations

from .presence import path_entries, path_is_dir, path_is_file
import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .configuration import CONFIG

_WALK_DIRS: Tuple[str, ...] = ("etc", "opt", "srv", "usr/local/etc", "usr/local/consul", "usr/local/nomad",
                               "var/lib/rancher", "home")


_SKIP_DIRS: Set[str] = {"proc", "sys", "dev", "run", "node_modules", ".git", "__pycache__", "raft", "serf",
                        "member", "snap", "wal", "alloc", "plugins", "site-packages", "dist-packages",
                        "checkpoint-signature", "proxy", "services"}


_ETCD_NAME_RE = re.compile(r"^(etcd(\.conf)?\.(ya?ml|json)|etcd\.conf|etcd\.env|etcd\.service|etcd)$", re.I)


def classify_path(p: Path) -> Optional[str]:
    name = p.name.lower()
    parent = str(p.parent).lower()
    if _ETCD_NAME_RE.match(name):
        if name == "etcd" and not re.search(r"/(default|sysconfig|conf\.d)$", parent):
            return None
        return "etcd"
    if name.endswith((".hcl", ".json", ".nomad")):
        if name.endswith(".nomad"):
            return None    # job specs, not agent configs
        pl = parent.replace("\\", "/")
        if name.startswith("consul") or "/consul" in pl:
            if name.endswith(".json") and not ("consul.d" in pl or name.startswith("consul")):
                return None
            return "consul"
        if name.startswith("nomad") or "/nomad" in pl:
            if name.endswith(".json") and not ("nomad.d" in pl or name.startswith("nomad")):
                return None
            return "nomad"
    return None


def discover(root: Path, limit: Optional[int] = None) -> Dict[str, List[Path]]:
    limit = limit or int(CONFIG.get("max_files", 400))
    max_depth = int(CONFIG.get("max_depth", 8))
    out: Dict[str, List[Path]] = {"consul": [], "etcd": [], "nomad": []}
    seen: Set[str] = set()
    starts = [root / d for d in _WALK_DIRS] if str(root) == "/" or path_is_dir(root / "etc") else [root]
    count = 0
    for start in starts:
        if not path_is_dir(start):
            continue
        base_depth = len(start.parts)
        for dirpath, dirnames, filenames in os.walk(start, followlinks=False):
            depth = len(Path(dirpath).parts) - base_depth
            dirnames[:] = sorted(x for x in dirnames if x not in _SKIP_DIRS and depth < max_depth)
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                kind = classify_path(p)
                if not kind:
                    continue
                try:
                    if not path_is_file(p) or p.stat().st_size > 2 * 1024 * 1024:
                        continue
                    key = str(p.resolve())
                except OSError:
                    continue
                if key in seen:
                    continue
                seen.add(key)
                out[kind].append(p)
                count += 1
                if count >= limit:
                    return out
    return out


def group_by_dir(paths: List[Path]) -> List[List[Path]]:
    """Consul / Nomad merge every file of a config directory (-config-dir semantics)."""
    groups: Dict[str, List[Path]] = {}
    singles: List[List[Path]] = []
    for p in paths:
        if p.parent.name.lower().endswith(".d"):
            groups.setdefault(str(p.parent), []).append(p)
        else:
            singles.append([p])
    return [sorted(g) for g in groups.values()] + singles


def expand_input(p: Path, product: str) -> List[Path]:
    if path_is_dir(p):
        if product == "etcd":
            return sorted(x for x in path_entries(p) if path_is_file(x) and classify_path(x) == "etcd")
        return sorted(x for x in path_entries(p) if path_is_file(x) and x.suffix.lower() in (".hcl", ".json"))
    return [p]
