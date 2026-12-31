from __future__ import annotations

import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the server to a path on this machine."""
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(real_path.resolve().relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)


def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None


def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)


def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)


def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)


def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)


def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)


class ParseError(Exception):
    def __init__(self, msg: str, line: int = 0) -> None:
        super().__init__(msg)
        self.msg = msg
        self.line = line


Token = Tuple[str, Any, int]   # (kind, value, line)


_HCL_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_\-.]*")


_HCL_NUM_RE = re.compile(r"-?(0x[0-9a-fA-F]+|\d+(\.\d+)?([eE][+-]?\d+)?)")


_HCL_ESC = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "/": "/"}


def hcl_tokenize(text: str) -> Tuple[List[Token], List[Tuple[str, int]]]:
    """Turn HCL source into tokens. Unknown characters become warnings, never fatal."""
    toks: List[Token] = []
    warns: List[Tuple[str, int]] = []
    i, n, line = 0, len(text), 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1; i += 1; continue
        if ch in " \t\r,;\ufeff":
            i += 1; continue
        if ch == "#" or text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise ParseError("unterminated /* comment", line)
            line += text.count("\n", i, j)
            i = j + 2
            continue
        if ch in "{}[]=:":
            toks.append((ch, ch, line)); i += 1; continue
        if ch == '"':
            j, buf, start = i + 1, [], line
            while True:
                if j >= n:
                    raise ParseError("unterminated string", start)
                c = text[j]
                if c == "\\" and j + 1 < n:
                    nx = text[j + 1]
                    if nx == "u" and j + 5 < n:
                        try:
                            buf.append(chr(int(text[j + 2:j + 6], 16))); j += 6; continue
                        except ValueError:
                            pass
                    buf.append(_HCL_ESC.get(nx, nx)); j += 2; continue
                if c == '"':
                    break
                if c == "\n":
                    line += 1
                buf.append(c); j += 1
            toks.append(("STR", "".join(buf), start))
            i = j + 1
            continue
        if text.startswith("<<", i):
            m = re.match(r"<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n", text[i:])
            if not m:
                raise ParseError("malformed heredoc", line)
            marker, start = m.group(1), line
            j = i + m.end()
            line += 1
            body: List[str] = []
            while True:
                if j >= n:
                    raise ParseError("unterminated heredoc " + marker, start)
                k = text.find("\n", j)
                ln = text[j:] if k < 0 else text[j:k]
                if ln.strip() == marker:
                    j = n if k < 0 else k
                    break
                body.append(ln)
                line += 1
                j = n if k < 0 else k + 1
            toks.append(("STR", "\n".join(body), start))
            i = j
            continue
        m = _HCL_NUM_RE.match(text, i)
        if m and (ch.isdigit() or (ch == "-" and i + 1 < n and text[i + 1].isdigit())):
            raw = m.group(0)
            try:
                val: Any = int(raw, 16) if raw.lower().startswith("0x") else (
                    float(raw) if any(c in raw for c in ".eE") else int(raw))
            except ValueError:
                val = raw
            # durations like 72h / 10s → keep as string
            end = m.end()
            if end < n and text[end].isalpha():
                m2 = re.match(r"[A-Za-z0-9_.]+", text[end:])
                raw += m2.group(0) if m2 else ""
                val = raw
                end += len(m2.group(0)) if m2 else 0
            toks.append(("NUM" if not isinstance(val, str) else "STR", val, line))
            i = end
            continue
        m = _HCL_IDENT_RE.match(text, i)
        if m:
            toks.append(("ID", m.group(0), line)); i = m.end(); continue
        warns.append(("unexpected character " + repr(ch), line))
        i += 1
    return toks, warns


class HclParser:
    def __init__(self, toks: List[Token]) -> None:
        self.t = toks
        self.i = 0
        self.lines: Dict[str, int] = {}
        self.dups: List[Tuple[str, int]] = []

    def peek(self) -> Optional[Token]:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self) -> Token:
        tk = self.t[self.i]
        self.i += 1
        return tk

    def parse(self) -> Dict[str, Any]:
        return self.body([], None)

    def body(self, prefix: List[str], end: Optional[str]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        while True:
            tk = self.peek()
            if tk is None:
                if end:
                    raise ParseError("unexpected end of file — missing '}'", (self.t[-1][2] if self.t else 0))
                return out
            if tk[0] == "}":
                if end:
                    self.i += 1
                    return out
                raise ParseError("unbalanced '}'", tk[2])
            if tk[0] not in ("ID", "STR", "NUM"):
                raise ParseError("unexpected token " + repr(tk[1]), tk[2])
            self.i += 1
            key = str(tk[1])
            nx = self.peek()
            if nx is not None and nx[0] in ("=", ":"):
                self.i += 1
                val = self.value(prefix + [key])
                path = ".".join(prefix + [key])
                if key in out and not isinstance(out[key], dict):
                    self.dups.append((path, tk[2]))
                out[key] = val
                self.lines[path] = tk[2]
                continue
            labels: List[str] = []
            while self.peek() is not None and self.peek()[0] in ("STR", "ID"):  # type: ignore[index]
                labels.append(str(self.take()[1]))
            nx = self.peek()
            if nx is None or nx[0] != "{":
                raise ParseError("expected '=' or '{' after " + repr(key), tk[2])
            self.i += 1
            keys = [key] + labels
            blk = self.body(prefix + keys, "}")
            node = out
            for k in keys[:-1]:
                if not isinstance(node.get(k), dict):
                    node[k] = {}
                node = node[k]
            last = keys[-1]
            if isinstance(node.get(last), dict):
                deep_merge(node[last], blk)
            else:
                node[last] = blk
            for d in range(1, len(keys) + 1):
                self.lines.setdefault(".".join(prefix + keys[:d]), tk[2])

    def value(self, path: List[str]) -> Any:
        tk = self.peek()
        if tk is None:
            raise ParseError("missing value", (self.t[-1][2] if self.t else 0))
        self.i += 1
        kind, val, ln = tk
        if kind in ("STR", "NUM"):
            return val
        if kind == "ID":
            low = str(val).lower()
            if low == "true":
                return True
            if low == "false":
                return False
            if low == "null":
                return None
            # function call / expression: swallow balanced parentheses loosely
            return val
        if kind == "[":
            items: List[Any] = []
            while True:
                nx = self.peek()
                if nx is None:
                    raise ParseError("unterminated list", ln)
                if nx[0] == "]":
                    self.i += 1
                    return items
                items.append(self.value(path))
        if kind == "{":
            return self.body(path, "}")
        raise ParseError("unexpected " + repr(val), ln)


def deep_merge(dst: Dict[str, Any], src: Dict[str, Any]) -> Dict[str, Any]:
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            deep_merge(dst[k], v)
        else:
            dst[k] = v
    return dst


def parse_hcl(text: str) -> Tuple[Dict[str, Any], Dict[str, int], List[Tuple[str, int]], List[Tuple[str, int]]]:
    """Returns (data, lines, duplicates, warnings). Raises ParseError."""
    toks, warns = hcl_tokenize(text)
    p = HclParser(toks)
    data = p.parse()
    return data, p.lines, p.dups, warns
