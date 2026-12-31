from __future__ import annotations

from .presence import path_exists, path_is_dir
import difflib
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .configuration import CONFIG
from .knowledge_base import _CONSUL_TOKEN_KEYS, _SECURITY_KEYS
from .path_helpers_root_aware import file_mode, is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .rule_catalogue import finding
from .value_helpers import is_reference, tb, tls_version_weak, weak_ciphers

def detect_etcd_format(text: str, suffix: str) -> str:
    if suffix == ".json" or text.lstrip().startswith("{"):
        return "json"
    if re.search(r"^\s*(export\s+)?ETCD_[A-Z_]+\s*=", text, re.M) or \
            re.search(r"--(listen-client-urls|data-dir|name|advertise-client-urls|client-cert-auth)\b", text):
        return "envflags"
    return "yaml"


def flatten_etcd(data: Dict[str, Any], lines: Dict[str, int]) -> Tuple[Dict[str, Any], Dict[str, int]]:
    """Map client-transport-security / peer-transport-security onto flag names."""
    out: Dict[str, Any] = {}
    ol: Dict[str, int] = {}
    for k, v in data.items():
        if k in ("client-transport-security", "peer-transport-security") and isinstance(v, dict):
            peer = k.startswith("peer")
            for sk, sv in v.items():
                nk = (_ETCD_PEER_MAP.get(sk, "peer-" + sk) if peer else sk)
                out[nk] = sv
                ol[nk] = lines.get(k + "." + sk, lines.get(k, 0))
        else:
            out[k] = v
            ol[k] = lines.get(k, 0)
    return out, ol


def check_tls_files(d: Doc, refs: List[Tuple[str, Any, bool]]) -> List[Dict[str, Any]]:
    """refs: (config path, value, is_private_key)."""
    out: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    base = d.paths[0].parent if d.paths else None
    for path, val, is_key in refs:
        if not val or not isinstance(val, str) or is_reference(val) or val in seen:
            continue
        seen.add(val)
        rp = d.ctx.real(val, base)
        if not path_exists(rp):
            out.append(d.f("OCX-035", path, path + " = " + val + " (not found)"))
            continue
        if is_key and CONFIG.get("check_perms", True) and (is_world_readable(rp) or
                                                          (is_group_readable(rp) and is_group_writable(rp))):
            out.append(d.f("OCX-034", path, val + " mode " + mode_str(rp)))
    return out


def check_perms(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return out
    for p in d.paths:
        disp = d.ctx.display(p)
        if not path_exists(p):
            continue
        if is_world_writable(p):
            out.append(finding("OCX-101", file=disp, evidence="mode " + mode_str(p)))
        elif is_group_writable(p):
            out.append(finding("OCX-102", file=disp, evidence="mode " + mode_str(p)))
        if is_world_readable(p) and disp in d.texts and _file_holds_secret(d, disp):
            out.append(finding("OCX-100", file=disp, evidence="mode " + mode_str(p) + ", holds inline secrets"))
    return out


def _file_holds_secret(d: Doc, disp: str) -> bool:
    for path, val in d.walk():
        fl, _ln = d.loc(path)
        if fl != disp:
            continue
        leaf = path.rsplit(".", 1)[-1].lower()
        if isinstance(val, str) and val and not is_reference(val) and (
                leaf in ("token", "encrypt", "private_key", "password") or
                (path in _CONSUL_TOKEN_KEYS)):
            return True
    return False


_DB_FILE_RE = re.compile(r"^(db|raft\.db|state\.db|.*\.snap|.*\.keyring|.*\.wal|client\.db|.*\.snapshot)$")


def check_data_dir(d: Doc, path_key: str, value: Any, strict: bool) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_data_dirs", True) or not CONFIG.get("check_perms", True):
        return out
    if not value or not isinstance(value, str) or is_reference(value):
        return out
    base = d.paths[0].parent if d.paths else None
    rp = d.ctx.real(value, base)
    if not path_is_dir(rp):
        return out
    m = file_mode(rp)
    if m is not None and (m & (0o077 if strict else 0o007)):
        out.append(d.f("OCX-051", path_key, value + " mode " + mode_str(rp) +
                       (" (etcd requires 0700)" if strict else "")))
    n = 0
    for dirpath, _dirs, files in os.walk(rp):
        for fn in files:
            n += 1
            if n > 2000:
                return out
            fp = Path(dirpath) / fn
            if _DB_FILE_RE.match(fn) and is_world_readable(fp):
                out.append(d.f("OCX-052", path_key, d.ctx.display(fp) + " mode " + mode_str(fp)))
    return out


def check_hygiene(d: Doc, known: Set[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for disp, msg, ln in d.errors:
        out.append(finding("OCX-103", file=disp, line=ln, evidence=msg))
    for disp, msg, ln in d.warnings:
        out.append(finding("OCX-103", file=disp, line=ln, evidence=msg, severity="info",
                           title="Parser warning"))
    for disp, key, ln in d.dups:
        out.append(finding("OCX-104", file=disp, line=ln, evidence=key))
    sec = _SECURITY_KEYS.get(d.product, set())
    for k in d.data:
        if k in known or k.startswith(("experimental", "unsafe")):
            continue
        close = difflib.get_close_matches(k, sorted(sec), n=1, cutoff=0.8)
        if close:
            fl, ln = d.loc(k)
            out.append(finding("OCX-105", file=fl, line=ln, evidence=k + " → did you mean " + close[0] + "?"))
    return out


def check_tls_params(d: Doc, ver_paths: List[str], cipher_paths: List[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for p in ver_paths:
        v = d.get(p)
        if v is not None and tls_version_weak(v):
            out.append(d.f("OCX-015", p, p + " = " + str(v)))
    for p in cipher_paths:
        bad = weak_ciphers(d.get(p))
        if bad:
            out.append(d.f("OCX-016", p, ", ".join(bad[:4]) + (" …" if len(bad) > 4 else "")))
    return out


def check_cors(d: Doc, key: str) -> List[Dict[str, Any]]:
    hdrs = d.get(key)
    return [d.f("OCX-021", key + "." + k, k + ": *") for k, v in (hdrs.items() if isinstance(hdrs, dict) else [])
            if k.lower() == "access-control-allow-origin" and str(v).strip() == "*"]


def check_log_debug(d: Doc, debug_key: str, level_key: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if tb(d.get(debug_key)):
        out.append(d.f("OCX-023", debug_key, debug_key + " = true"))
    lv = str(d.get(level_key) or "").strip().lower()
    if lv in ("debug", "trace"):
        out.append(d.f("OCX-024", level_key, level_key + " = " + lv.upper()))
    return out


import json
from typing import Any, Dict, List, Optional, Set, Tuple

from .json_yaml_lite_env_flag_parsers import _json_lines, _normalise_json, parse_env_flags, parse_yaml_lite
from .path_helpers_root_aware import Ctx, ParseError, deep_merge, parse_hcl

_ETCD_PEER_MAP = {"allowed-cn": "peer-cert-allowed-cn", "allowed-hostname": "peer-cert-allowed-hostname",
                  "crl-file": "peer-crl-file"}


class Doc:
    """A parsed Consul / Nomad / etcd configuration, merged across files like the agent would."""

    def __init__(self, product: str, paths: List[Path], ctx: Ctx, display: Optional[str] = None) -> None:
        self.product = product
        self.paths = paths
        self.ctx = ctx
        self.display = display or (ctx.display(paths[0]) if len(paths) == 1 else
                                   ctx.display(paths[0].parent) + "/")
        self.data: Dict[str, Any] = {}
        self.origin: Dict[str, Tuple[str, int]] = {}
        self.errors: List[Tuple[str, str, int]] = []
        self.warnings: List[Tuple[str, str, int]] = []
        self.dups: List[Tuple[str, str, int]] = []
        self.formats: Set[str] = set()
        self.read_errors: List[Tuple[str, str]] = []
        self.texts: Dict[str, str] = {}

    # ── loading ─────────────────────────────────────────────
    def load(self) -> "Doc":
        for p in self.paths:
            disp = self.ctx.display(p)
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError as e:
                self.read_errors.append((disp, str(e)))
                continue
            self.texts[disp] = text
            self.parse_text(text, disp, p.suffix.lower(), p.name.lower())
        return self

    def parse_text(self, text: str, disp: str, suffix: str = "", name: str = "") -> "Doc":
        data: Dict[str, Any] = {}
        lines: Dict[str, int] = {}
        dups: List[Tuple[str, int]] = []
        try:
            if self.product == "etcd":
                fmt = detect_etcd_format(text, suffix)
                if fmt == "envflags":
                    data, lines = parse_env_flags(text)
                elif fmt == "json":
                    raw = json.loads(text)
                    data = raw if isinstance(raw, dict) else {}
                    lines = _json_lines(text, data)
                else:
                    data, lines, dups = parse_yaml_lite(text)
                data, lines = flatten_etcd(data, lines)
            else:
                stripped = text.lstrip()
                if suffix == ".json" or stripped.startswith("{"):
                    fmt = "json"
                    raw = json.loads(text)
                    data = _normalise_json(raw) if isinstance(raw, dict) else {}
                    lines = _json_lines(text, data)
                else:
                    fmt = "hcl"
                    data, lines, dups, warns = parse_hcl(text)
                    for w, ln in warns:
                        self.warnings.append((disp, w, ln))
            self.formats.add(fmt)
        except ParseError as e:
            self.errors.append((disp, e.msg, e.line))
            return self
        except ValueError as e:   # json.JSONDecodeError
            ln = getattr(e, "lineno", 0)
            self.errors.append((disp, str(e).split(":")[0], ln))
            return self
        deep_merge(self.data, data)
        for k, ln in lines.items():
            self.origin[k] = (disp, ln)
        for k, ln in dups:
            self.dups.append((disp, k, ln))
        return self

    # ── access ──────────────────────────────────────────────
    def get(self, path: str, default: Any = None) -> Any:
        node: Any = self.data
        parts = path.split(".")
        i = 0
        while i < len(parts):
            if not isinstance(node, dict):
                return default
            # allow keys that themselves contain dots (client.options "driver.raw_exec.enable")
            for j in range(len(parts), i, -1):
                k = ".".join(parts[i:j])
                if k in node:
                    node = node[k]
                    i = j
                    break
            else:
                return default
        return node

    def has(self, path: str) -> bool:
        sentinel = object()
        return self.get(path, sentinel) is not sentinel

    def first(self, *paths: str) -> Tuple[Optional[str], Any]:
        for p in paths:
            if self.has(p):
                return p, self.get(p)
        return None, None

    def loc(self, path: Optional[str]) -> Tuple[str, int]:
        if path and path in self.origin:
            return self.origin[path]
        if path:
            parts = path.split(".")
            while parts:
                k = ".".join(parts)
                if k in self.origin:
                    return self.origin[k]
                parts.pop()
        return (self.display if len(self.paths) != 1 else self.ctx.display(self.paths[0])), 0

    def f(self, rid: str, path: Optional[str], evidence: str = "", **kw: Any) -> Dict[str, Any]:
        fl, ln = self.loc(path)
        return finding(rid, evidence=evidence, file=fl, line=ln, **kw)

    def walk(self) -> List[Tuple[str, Any]]:
        out: List[Tuple[str, Any]] = []

        def rec(node: Any, prefix: List[str]) -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    rec(v, prefix + [str(k)])
            elif isinstance(node, list):
                for x in node:
                    if isinstance(x, dict):
                        rec(x, prefix)
                    else:
                        out.append((".".join(prefix), x))
            else:
                out.append((".".join(prefix), node))
        rec(self.data, [])
        return out
